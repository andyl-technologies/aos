//! Production Native admission over real SQL and independently signed TLS discovery.

use std::sync::atomic::{AtomicUsize, Ordering};

use aos_hub_db::db::NewSurfacePlacementSpec;
use aos_hub_db::storage_work::STORAGE_CAPABILITIES_PATH;
use aos_hub_db::storage_work::STORAGE_WORK_SIGNATURE_HEADER;
use aos_hub_model::domain::Permission;
use aos_hub_model::domain::Principal;
use axum::{Router, body::Bytes, http::HeaderMap, routing::post};

use super::*;
use sha2::Digest as _;

#[path = "declarative_tests.rs"]
mod declarative_tests;

#[path = "empty_tests.rs"]
mod empty_tests;

#[path = "inline_tests.rs"]
mod inline_tests;

#[path = "recovery_tests.rs"]
mod recovery_tests;

fn context(origin: &str, nonce: u8) -> DirectRequestContext {
    let now = current_time().unwrap();
    DirectRequestContext {
        deployment_id: "deployment-1".into(),
        executor_public_origin: origin.into(),
        public_authority: url::Url::parse(origin).unwrap().host_str().unwrap().into(),
        foreground: DirectForegroundBudget {
            invocation_id: hex::encode([nonce; 32]),
            issued_at: WireInteger::new(now),
            expires_at: WireInteger::new(now + 30),
        },
        request_nonce: hex::encode([nonce; 32]),
        request_body_sha256: "f".repeat(64),
        public_method: "POST".into(),
        public_path: "/aos.hub.v1.DirectUploadService/BeginBatch".into(),
        issued_at: WireInteger::new(now),
        expires_at: WireInteger::new(now + 30),
    }
}

async fn rpc(db: Arc<Database>, http: reqwest::Client) -> Arc<RpcService> {
    let surface = Arc::new(crate::coreports::HubSurfaceProvider::new(
        db.clone(),
        http.clone(),
        None,
    ));
    Arc::new(RpcService::new(
        db.clone(),
        JwtKeys::random(),
        "https://localhost".into(),
        Arc::new(crate::ratelimit::RateLimiter::new()),
        surface,
        Arc::new(crate::coreports::HubSurfaceWriteProvider::new(
            db.clone(),
            http,
        )),
        Arc::new(aos_hub_service::lease::InMemoryLease::new()),
        Arc::new(crate::coreports::HubReindexer::new(db.clone(), None)),
        Arc::new(aos_hub_service::topology_probe::DatabaseTopologyProbeScheduler::new(db)),
        None,
    ))
}

#[tokio::test]
async fn sixty_four_real_admissions_share_one_signed_discovery_and_new_invocation_refetches() {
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
        panic!("managed test projection required");
    };
    let storage_key = StorageWorkKey::new(&[11; 32]).unwrap();
    let guard_key = StorageWorkKey::new(&[12; 32]).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let endpoint_calls = calls.clone();
    let endpoint_key = storage_key.clone();
    let endpoint_origin = origin.clone();
    let app = Router::new().route(
        STORAGE_CAPABILITIES_PATH,
        post(move |headers: HeaderMap, body: Bytes| {
            let key = endpoint_key.clone();
            let origin = endpoint_origin.clone();
            let calls = endpoint_calls.clone();
            let managed = managed.clone();
            let policy = private_stage_policy.clone();
            let runtime = runtime_qualification.clone();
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
                    current_time().unwrap(),
                )
                .unwrap();
                calls.fetch_add(1, Ordering::SeqCst);
                let reply = sign_direct_storage_capabilities_reply(
                    &key,
                    &DirectStorageCapabilitiesReply {
                        request,
                        capabilities: DirectStorageCapabilities {
                            version: 2,
                            capability: DIRECT_UPLOAD_CAPABILITY.into(),
                            profile: Some(managed),
                            private_stage_policy: Some(policy),
                            runtime_qualification: Some(runtime),
                            external_profiles: Vec::new(),
                        },
                    },
                )
                .unwrap();
                (
                    [(STORAGE_WORK_SIGNATURE_HEADER, reply.signature)],
                    reply.body,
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
    let server = tokio::spawn(async move {
        axum::serve(tls, app).await.unwrap();
    });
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
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("hub-private-objects"))
        .await
        .unwrap();
    let user = db
        .create_user("batch-profile@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, token_secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::RegistryConfigure],
            None,
            None,
        )
        .await
        .unwrap();
    let keys = JwtKeys::random();
    let claims = keys
        .verify(
            &keys
                .mint(
                    &db.validate_token(&token_secret).await.unwrap().unwrap(),
                    900,
                )
                .unwrap(),
        )
        .unwrap();
    let mut intents = Vec::new();
    for index in 0..65 {
        let cache = db
            .create_binary_cache(
                None,
                &format!("batch-{index}"),
                "Batch",
                "private",
                0,
                "none",
                false,
            )
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::BinaryCache(cache),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: format!("cache-{index}"),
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
            SurfaceTarget::BinaryCache(cache),
            &format!("authority-{index}"),
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            1,
        )
        .await
        .unwrap();
        let cache = db.binary_cache_by_id(cache).await.unwrap().unwrap();
        intents.push(DirectUploadIntent {
            version: 1,
            client_operation_id: format!("{index:064x}"),
            target: DirectUploadTarget::CacheObject {
                cache_id: cache.stable_id,
                path: "nar/source.nar".into(),
            },
            expected_sha256: "a".repeat(64),
            byte_size: WireInteger::new(1),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        });
    }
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
        clock_uncertainty_seconds: 1,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    };
    let service = DirectUploadService::new(db.clone(), Arc::new(authority.clone()));
    let first = DirectLogicalRequestEnvelope {
        context: context(&origin, 1),
        request: DirectUploadLogicalRequest::Admission {
            intents: intents[..64].to_vec(),
        },
    };
    let started = std::time::Instant::now();
    let reply = service
        .dispatch(&claims, &first, current_time().unwrap() as i64)
        .await
        .unwrap();
    assert!(
        reply.errors.is_empty(),
        "unexpected admission errors: {:?}",
        reply.errors
    );
    assert_eq!(reply.admissions.len(), 64);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let now_for_ttl = current_time().unwrap();
    let admitted_ttl = reply.admissions[0]
        .expires_at
        .get()
        .saturating_sub(now_for_ttl);
    assert!(
        admitted_ttl > 3600
            && admitted_ttl <= super::super::DIRECT_UPLOAD_SESSION_TTL_SECONDS as u64,
        "admitted session TTL should use the 4-hour direct-upload lifetime, got {admitted_ttl}s"
    );
    assert_large_placement_reply_budget(&reply, &first.context, 1);
    assert_large_placement_reply_budget(&reply, &first.context, 4);
    assert_large_placement_reply_budget(&reply, &first.context, MAX_DIRECT_PLACEMENTS);
    let mut expected_budget = super::reply_budget::ReplyBudget::default();
    for placement in &reply.admissions[0].placements {
        expected_budget.include(placement, "deployment-1").unwrap();
    }
    assert_eq!(
        expected_budget.maximum_items().unwrap(),
        aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY as u32
    );
    let mut wave_reply = reply.clone();
    wave_reply
        .admissions
        .truncate(aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY);
    wave_reply
        .sessions
        .truncate(aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY);
    wave_reply.validate("deployment-1").unwrap();
    let wave_envelope = DirectLogicalReplyEnvelope {
        context: first.context.clone(),
        reply: wave_reply,
    };
    let wave_key = StorageWorkKey::new([22; 32]).unwrap();
    let signed_wave = sign_direct_logical_reply(&wave_key, &wave_envelope).unwrap();
    assert!(signed_wave.body.len() <= MAX_DIRECT_LOGICAL_CONTROL_BYTES);
    let verified_wave = verify_direct_logical_reply(
        &wave_key,
        &signed_wave.signature,
        &signed_wave.body,
        &first.context,
        first.context.issued_at.get(),
    )
    .unwrap();
    assert_eq!(verified_wave, wave_envelope);
    let public_wave = DirectUploadResponse {
        operation_id: "ab".repeat(32),
        sessions: verified_wave.reply.sessions.clone(),
        grants: Vec::new(),
        errors: Vec::new(),
    };
    let encoded_public_wave = encode_direct_control(&public_wave).unwrap();
    assert!(
        encoded_public_wave.len() <= MAX_DIRECT_CONTROL_BYTES,
        "32-item public response must remain within the 256 KiB public client bound"
    );
    eprintln!(
        "64 production Native admissions: {:?}, signed profile requests: 1",
        started.elapsed()
    );

    let second = DirectLogicalRequestEnvelope {
        context: context(&origin, 2),
        request: DirectUploadLogicalRequest::Admission {
            intents: vec![intents[64].clone()],
        },
    };
    let reply = service
        .dispatch(&claims, &second, current_time().unwrap() as i64)
        .await
        .unwrap();
    assert!(reply.errors.is_empty());
    assert_eq!(reply.admissions.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let scoped = authority.clone();
    scoped
        .current_profiles(&first.context, current_time().unwrap() as i64)
        .await
        .unwrap();
    let mut changed_context = first.context.clone();
    changed_context.request_nonce = "ab".repeat(32);
    assert!(
        scoped
            .current_profiles(&changed_context, current_time().unwrap() as i64)
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let mut mismatched_authority = authority;
    mismatched_authority.deployment = "deployment-2".into();
    assert!(
        mismatched_authority
            .current_profiles(&context(&origin, 3), current_time().unwrap() as i64)
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let mut empty = intents[0].clone();
    if let DirectUploadTarget::CacheObject { path, .. } = &mut empty.target {
        *path = "nar/empty.nar".into();
    }
    empty.client_operation_id = "fc".repeat(32);
    empty.byte_size = WireInteger::new(0);
    empty.expected_sha256 = hex::encode(sha2::Sha256::digest([]));
    let empty_reply = service
        .dispatch(
            &claims,
            &DirectLogicalRequestEnvelope {
                context: context(&origin, 4),
                request: DirectUploadLogicalRequest::Admission {
                    intents: vec![empty],
                },
            },
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert!(empty_reply.errors.is_empty());
    assert_eq!(empty_reply.admissions.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    let cache = match &intents[0].target {
        DirectUploadTarget::CacheObject { cache_id, .. } => cache_id.clone(),
        _ => panic!("cache fixture required"),
    };
    let caps = service
        .get_capabilities(
            &claims,
            &DirectCapabilitiesTarget::Cache { cache_id: cache },
            "deployment-1",
            current_time().unwrap() as i64,
        )
        .await
        .unwrap();
    assert_eq!(caps.minimum_object_bytes.get(), 0);
    assert_eq!(
        caps.maximum_batch_items,
        expected_budget.maximum_items().unwrap()
    );
    assert_eq!(
        caps.maximum_control_bytes as usize, MAX_DIRECT_CONTROL_BYTES,
        "public discovery keeps the 256 KiB client control bound for backward compatibility"
    );
    assert_eq!(MAX_DIRECT_CONTROL_BYTES, 256 * 1024);
    assert_eq!(
        caps.maximum_batch_items,
        aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY as u32,
        "foreground batches should advertise one full Native authority execution wave when placement snapshots fit"
    );

    // Cache targets never publish inline. The same placements would admit an
    // inline publication batch whose advertised pair still validates.
    assert_eq!(caps.maximum_inline_items, 0);
    assert_eq!(caps.maximum_inline_object_bytes.get(), 0);
    let inline_items = expected_budget.maximum_inline_items().unwrap();
    assert!((1..=MAX_DIRECT_INLINE_ITEMS).contains(&inline_items));
    let mut inline = caps.clone();
    inline.maximum_inline_items = u32::try_from(inline_items).unwrap();
    inline.maximum_inline_object_bytes = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES);
    inline.validate().unwrap();
    server.abort();
}

fn assert_large_placement_reply_budget(
    original: &DirectUploadLogicalReply,
    context: &DirectRequestContext,
    placement_count: usize,
) {
    let deployment = &context.deployment_id;
    let mut reply = original.clone();
    for (admission, status) in reply.admissions.iter_mut().zip(&mut reply.sessions) {
        let template = admission.placements[0].clone();
        admission.placements.clear();
        for index in 1..=placement_count {
            let mut placement = template.clone();
            placement.placement_id = WireInteger::new(index as u64);
            placement.final_key = format!("objects/{}", "\"".repeat(1016));
            for credential in [
                &mut placement.write_credential,
                &mut placement.read_credential,
                &mut placement.presign_credential,
            ] {
                credential.credential_id = "credential".repeat(25);
                credential.secret_version_ref = "version".repeat(36);
            }
            admission.placements.push(placement);
        }
        if let DirectUploadTarget::CacheObject { path, .. } = &mut admission.intent.target {
            *path = "\"".repeat(1024);
        }
        admission.logical_fingerprint = admission.fingerprint(deployment).unwrap();
        status.session.logical_fingerprint = admission.logical_fingerprint.clone();
        status.intent = admission.intent.clone();
        status.placements = admission
            .placements
            .iter()
            .map(|placement| placement.public_ref(deployment).unwrap())
            .collect();
    }

    assert!(reply.validate(deployment).is_err());
    let mut budget = super::reply_budget::ReplyBudget::default();
    for placement in &reply.admissions[0].placements {
        budget.include(placement, deployment).unwrap();
    }
    let maximum = budget.maximum_items().unwrap() as usize;
    assert!((1..MAX_DIRECT_BATCH_ITEMS).contains(&maximum));
    if placement_count == 4 {
        assert!(maximum >= 2);
    }

    reply.admissions.truncate(maximum);
    reply.sessions.truncate(maximum);
    reply.validate(deployment).unwrap();
    let envelope = DirectLogicalReplyEnvelope {
        context: context.clone(),
        reply,
    };
    let key = StorageWorkKey::new([21; 32]).unwrap();
    let signed = sign_direct_logical_reply(&key, &envelope).unwrap();
    let verified = verify_direct_logical_reply(
        &key,
        &signed.signature,
        &signed.body,
        context,
        context.issued_at.get(),
    )
    .unwrap();
    assert_eq!(verified, envelope);
    assert!(signed.body.len() <= MAX_DIRECT_LOGICAL_CONTROL_BYTES);

    let public_response = DirectUploadResponse {
        operation_id: "cd".repeat(32),
        sessions: verified.reply.sessions.clone(),
        grants: Vec::new(),
        errors: Vec::new(),
    };
    let encoded_public = encode_direct_control(&public_response).unwrap();
    assert!(
        encoded_public.len() <= MAX_DIRECT_CONTROL_BYTES,
        "public client reply for {maximum} items with {placement_count} placements must stay within the 256 KiB public bound"
    );
}
