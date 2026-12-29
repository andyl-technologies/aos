//! Production Native inline Visibility pointer authorization and commit tests.
//!
//! Exercises [`DirectUploadService::dispatch_inline`] against the real
//! [`NativeDirectUploadAuthority`], real SQLite state, and a signed TLS
//! capabilities endpoint so inline commits cannot diverge from Native's
//! `authorize_session` contract.

use aos_hub_db::db::{
    DirectInlineState, NewRegistryPublication, RegistryPublicationManifestObject,
    UpdateSurfacePlacementSpec,
};
use aos_hub_service::direct_upload::DirectInlineKeys;

use super::*;

const INITIAL_HEAD_ETAG: &str = "\"11111111111111111111111111111111\"";
const MOVED_HEAD_ETAG: &str = "\"22222222222222222222222222222222\"";
const COMMITTED_HEAD_ETAG: &str = "\"33333333333333333333333333333333\"";
const COMMITTED_MAIN_ETAG: &str = "\"44444444444444444444444444444444\"";
const PUBLICATION_ID: &str = "inline-native-publication";

struct InlineFixture {
    db: Arc<Database>,
    authority: NativeDirectUploadAuthority,
    service: DirectUploadService,
    claims: Claims,
    user_id: i64,
    registry_id: i64,
    placement_id: i64,
    origin: String,
    storage_key: StorageWorkKey,
    guard_key: StorageWorkKey,
    intents: Vec<DirectUploadIntent>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for InlineFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl InlineFixture {
    async fn setup(pointers: &[(&str, &str)]) -> Self {
        Self::setup_with_legacy(pointers, &[]).await
    }

    async fn setup_with_legacy(pointers: &[(&str, &str)], legacy_paths: &[&str]) -> Self {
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
        let clock_uncertainty = managed.clock_uncertainty_seconds.get();
        let storage_key = StorageWorkKey::new(&[31; 32]).unwrap();
        let guard_key = StorageWorkKey::new(&[32; 32]).unwrap();
        let endpoint_key = storage_key.clone();
        let endpoint_origin = origin.clone();
        let app = Router::new().route(
            STORAGE_CAPABILITIES_PATH,
            post(move |headers: HeaderMap, body: Bytes| {
                let key = endpoint_key.clone();
                let origin = endpoint_origin.clone();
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
                        current_time().unwrap() + clock_uncertainty,
                    )
                    .unwrap();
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
        let server = tokio::spawn(async move {
            axum::serve(tls, app).await.unwrap();
        });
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
        let user_id = db
            .create_user("inline-native@example.test", None)
            .await
            .unwrap();
        let backup_owner = db
            .create_user("inline-native-owner@example.test", None)
            .await
            .unwrap();
        db.grant_membership("user", backup_owner, "instance", "owner")
            .await
            .unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let (_, token_secret) = db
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
        let claims = jwt_keys
            .verify(
                &jwt_keys
                    .mint(
                        &db.validate_token(&token_secret).await.unwrap().unwrap(),
                        900,
                    )
                    .unwrap(),
            )
            .unwrap();

        let registry_id = db
            .register_registry("inline-native-registry", &[], false)
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "inline-native-registry".into(),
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
            SurfaceTarget::Registry(registry_id),
            "inline-native-authority",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            1,
        )
        .await
        .unwrap();

        let now = current_time().unwrap() as i64;
        let objects: Vec<_> = pointers
            .iter()
            .map(|(path, digit)| RegistryPublicationManifestObject {
                object_key: (*path).into(),
                expected_hash: digit.repeat(64),
                expected_size: 1,
                object_kind: "mutable_pointer".into(),
            })
            .collect();
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: PUBLICATION_ID.into(),
            registry_id,
            generation: "inline-generation".into(),
            manifest_digest: "a".repeat(64),
            refs_digest: "b".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        for path in legacy_paths {
            db.create_surface_object(&aos_hub_db::db::SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: (*path).into(),
                content_hash: Some("4".repeat(64)),
                size: Some(1),
                object_kind: "mutable_pointer".into(),
                mutable_publication_id: Some(PUBLICATION_ID.into()),
            })
            .await
            .unwrap();
        }
        let manifest_session = db
            .begin_registry_publication_manifest_session(
                PUBLICATION_ID,
                registry_id,
                &"a".repeat(64),
                i64::try_from(objects.len()).unwrap(),
                "inline-lease",
                now,
            )
            .await
            .unwrap();
        db.append_registry_publication_manifest_chunk(
            PUBLICATION_ID,
            &manifest_session.lease_token,
            0,
            &"c".repeat(64),
            &objects,
            now,
        )
        .await
        .unwrap();
        db.seal_registry_publication_manifest_session(
            PUBLICATION_ID,
            &manifest_session.lease_token,
            &[placement.id],
            now,
        )
        .await
        .unwrap();
        assert!(
            db.advance_registry_publication(PUBLICATION_ID, "preparing", "writing_pointers", now)
                .await
                .unwrap()
        );
        let refreshed_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        db.begin_registry_pointer_advance(
            PUBLICATION_ID,
            placement.id,
            refreshed_placement.resource_version,
            refreshed_placement.watermark_resource_version.unwrap(),
            now,
        )
        .await
        .unwrap();

        // Give the first pointer an existing strong ETag so both Match and Absent
        // conditions are exercised through the real authority.
        let mut intents = Vec::with_capacity(pointers.len());
        for (index, (path, digit)) in pointers.iter().enumerate() {
            let object = db
                .surface_object_named(SurfaceTarget::Registry(registry_id), path)
                .await
                .unwrap()
                .unwrap();
            if index == 0 {
                db.record_registry_publication_object_presence(
                    PUBLICATION_ID,
                    object.id,
                    placement.id,
                    &digit.repeat(64),
                    1,
                    Some(INITIAL_HEAD_ETAG),
                    now,
                )
                .await
                .unwrap();
            }
            intents.push(DirectUploadIntent {
                version: 1,
                client_operation_id: format!("{:064x}", index + 1),
                target: DirectUploadTarget::PublicationObject {
                    publication_id: PUBLICATION_ID.into(),
                    surface_object_id: WireInteger::new(u64::try_from(object.id).unwrap()),
                    path: (*path).into(),
                },
                expected_sha256: digit.repeat(64),
                byte_size: WireInteger::new(1),
                part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
                dependency_phase: DirectDependencyPhase::Visibility,
                transfer_mode: DirectTransferMode::DirectRequired,
            });
        }

        let authority = NativeDirectUploadAuthority {
            db: db.clone(),
            rpc: rpc(db.clone(), http.clone()).await,
            worker_origin: origin.clone(),
            executor_origin: origin.clone(),
            deployment: "deployment-1".into(),
            storage_key: storage_key.clone(),
            guard_key: guard_key.clone(),
            trust: Arc::new(trust),
            http,
            clock_uncertainty_seconds: clock_uncertainty,
            discovery: Arc::new(tokio::sync::OnceCell::new()),
            publication_preparations: None,
            lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
        };
        let service = DirectUploadService::new(db.clone(), Arc::new(authority.clone()));

        Self {
            db,
            authority,
            service,
            claims,
            user_id,
            registry_id,
            placement_id: placement.id,
            origin,
            storage_key,
            guard_key,
            intents,
            server,
        }
    }

    fn keys(&self) -> DirectInlineKeys<'_> {
        DirectInlineKeys {
            storage: &self.storage_key,
            guard: &self.guard_key,
        }
    }

    fn inline_context(&self, nonce: u8) -> DirectRequestContext {
        let mut ctx = context(&self.origin, nonce);
        ctx.public_path = DIRECT_INLINE_PUBLIC_PATH.into();
        ctx
    }

    async fn dispatch_inline(
        &self,
        request: DirectInlineLogicalRequest,
        nonce: u8,
    ) -> DirectInlineLogicalReply {
        let now = self.authority.current_time().unwrap();
        self.service
            .dispatch_inline(
                &self.claims,
                &DirectInlineRequestEnvelope {
                    context: self.inline_context(nonce),
                    request,
                },
                self.keys(),
                now,
            )
            .await
            .unwrap()
    }

    fn sign_receipt(
        &self,
        admission: &DirectUploadAdmission,
        etag: &str,
        permission_digest: &str,
    ) -> DirectSignedInlineReceipt {
        let session = DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        };
        let placement_id = admission.placements[0].placement_id;
        DirectInlineReceipt {
            deployment_id: "deployment-1".into(),
            operation_id: direct_inline_operation_id(&session, placement_id).unwrap(),
            session,
            admission_digest: direct_inline_admission_digest(admission).unwrap(),
            placement_id,
            permission_digest: permission_digest.into(),
            sha256: admission.intent.expected_sha256.clone(),
            byte_size: admission.intent.byte_size,
            final_etag: etag.into(),
            provider_version: Some(format!("version-{}", admission.session_id)),
        }
        .sign(&self.guard_key)
        .unwrap()
    }
}

#[tokio::test]
async fn inline_authorize_commit_and_replays_succeed_with_native_authority() {
    let fixture = InlineFixture::setup(&[("HEAD", "7"), ("refs/heads/main", "8")]).await;

    // 1. InlineAuthorize retains both originals with their initial conditions.
    let auth_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: fixture.intents.clone(),
            },
            1,
        )
        .await;
    assert!(
        auth_reply.errors.is_empty(),
        "unexpected inline authorize errors: {:?}",
        auth_reply.errors
    );
    assert_eq!(auth_reply.admissions.len(), 2);
    assert_eq!(auth_reply.permissions.len(), 2);
    assert!(auth_reply.sessions.is_empty());

    let now = u64::try_from(fixture.authority.current_time().unwrap()).unwrap();
    let head_perm = auth_reply.permissions[0]
        .verify(&fixture.storage_key, "deployment-1", now)
        .unwrap();
    let main_perm = auth_reply.permissions[1]
        .verify(&fixture.storage_key, "deployment-1", now)
        .unwrap();
    assert_eq!(
        head_perm.condition,
        DirectInlineCondition::Match {
            etag: INITIAL_HEAD_ETAG.into()
        }
    );
    assert_eq!(main_perm.condition, DirectInlineCondition::Absent {});

    // 2. Replaying InlineAuthorize re-authorizes via NativeDirectUploadAuthority
    //    and preserves the original retained condition even if the catalogue moved.
    let head_object_id = match &fixture.intents[0].target {
        DirectUploadTarget::PublicationObject {
            surface_object_id, ..
        } => i64::try_from(surface_object_id.get()).unwrap(),
        _ => panic!("publication object required"),
    };
    fixture
        .db
        .record_registry_publication_object_presence(
            PUBLICATION_ID,
            head_object_id,
            fixture.placement_id,
            &fixture.intents[0].expected_sha256,
            1,
            Some(MOVED_HEAD_ETAG),
            i64::try_from(now).unwrap(),
        )
        .await
        .unwrap();
    let replay_auth = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: fixture.intents.clone(),
            },
            2,
        )
        .await;
    assert!(
        replay_auth.errors.is_empty(),
        "unexpected inline authorize replay errors: {:?}",
        replay_auth.errors
    );
    assert_eq!(replay_auth.admissions.len(), 2);
    assert_eq!(replay_auth.permissions.len(), 2);
    let replayed_head_perm = replay_auth.permissions[0]
        .verify(&fixture.storage_key, "deployment-1", now)
        .unwrap();
    assert_eq!(
        replayed_head_perm.condition,
        DirectInlineCondition::Match {
            etag: INITIAL_HEAD_ETAG.into()
        }
    );

    // 3. InlineCommit authorizes via DirectPositiveMetadataPhase::InlineCommit
    //    and commits both originals atomically.
    let receipts = vec![
        fixture.sign_receipt(
            &auth_reply.admissions[0],
            COMMITTED_HEAD_ETAG,
            &"5".repeat(64),
        ),
        fixture.sign_receipt(
            &auth_reply.admissions[1],
            COMMITTED_MAIN_ETAG,
            &"5".repeat(64),
        ),
    ];
    let commit_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Commit {
                receipts: receipts.clone(),
            },
            3,
        )
        .await;
    assert!(
        commit_reply.errors.is_empty(),
        "unexpected inline commit errors: {:?}",
        commit_reply.errors
    );
    assert_eq!(commit_reply.sessions.len(), 2);
    for status in &commit_reply.sessions {
        assert_eq!(status.state, DirectSessionState::Committed);
        assert!(!status.outstanding_grants);
    }

    for (admission, expected_etag) in auth_reply
        .admissions
        .iter()
        .zip([COMMITTED_HEAD_ETAG, COMMITTED_MAIN_ETAG])
    {
        let stored = fixture
            .db
            .direct_inline_object("deployment-1", &admission.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.state, DirectInlineState::Committed);
        assert_eq!(stored.receipts.len(), 1);
        assert_eq!(stored.receipts[0].final_etag, expected_etag);

        let path = match &admission.intent.target {
            DirectUploadTarget::PublicationObject { path, .. } => path.as_str(),
            _ => panic!("publication object required"),
        };
        let presence = fixture
            .db
            .list_object_presence(SurfaceTarget::Registry(fixture.registry_id), path)
            .await
            .unwrap();
        assert_eq!(presence.len(), 1);
        assert_eq!(presence[0].state, "present");
        assert_eq!(
            presence[0].content_digest.as_deref(),
            Some(admission.intent.expected_sha256.as_str())
        );
        assert_eq!(presence[0].size, Some(1));

        let observed = fixture
            .db
            .direct_inline_conditions(admission)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            observed[0].condition,
            DirectInlineCondition::Match {
                etag: expected_etag.into()
            }
        );
    }

    // 4. Replaying InlineCommit with identical receipts (even with a new
    //    permission digest) confirms committed status; conflicting receipts fail.
    let resigned_receipts = vec![
        fixture.sign_receipt(
            &auth_reply.admissions[0],
            COMMITTED_HEAD_ETAG,
            &"6".repeat(64),
        ),
        fixture.sign_receipt(
            &auth_reply.admissions[1],
            COMMITTED_MAIN_ETAG,
            &"6".repeat(64),
        ),
    ];
    let commit_replay = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Commit {
                receipts: resigned_receipts,
            },
            4,
        )
        .await;
    assert!(
        commit_replay.errors.is_empty(),
        "{:?}",
        commit_replay.errors
    );
    assert_eq!(commit_replay.sessions.len(), 2);
    assert!(
        commit_replay
            .sessions
            .iter()
            .all(|status| status.state == DirectSessionState::Committed)
    );

    let conflicting_receipt = fixture.sign_receipt(
        &auth_reply.admissions[0],
        "\"99999999999999999999999999999999\"",
        &"6".repeat(64),
    );
    let conflict_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Commit {
                receipts: vec![conflicting_receipt],
            },
            5,
        )
        .await;
    assert!(conflict_reply.sessions.is_empty());
    assert_eq!(conflict_reply.errors.len(), 1);
    assert_eq!(
        conflict_reply.errors[0].item_id,
        auth_reply.admissions[0].session_id
    );
    assert_eq!(conflict_reply.errors[0].code, DirectItemErrorCode::Conflict);

    // 5. Replaying InlineAuthorize after commit returns committed statuses only.
    let post_commit_auth = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: fixture.intents.clone(),
            },
            6,
        )
        .await;
    assert!(
        post_commit_auth.errors.is_empty(),
        "{:?}",
        post_commit_auth.errors
    );
    assert!(post_commit_auth.admissions.is_empty());
    assert!(post_commit_auth.permissions.is_empty());
    assert_eq!(post_commit_auth.sessions.len(), 2);
    assert!(
        post_commit_auth
            .sessions
            .iter()
            .all(|status| status.state == DirectSessionState::Committed)
    );
}

#[tokio::test]
async fn inline_commit_rejects_revoked_iam_topology_drift_and_expiry() {
    let fixture = InlineFixture::setup(&[
        ("HEAD", "7"),
        ("refs/heads/main", "8"),
        ("refs/heads/next", "9"),
    ])
    .await;

    let auth_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: fixture.intents.clone(),
            },
            10,
        )
        .await;
    assert!(auth_reply.errors.is_empty(), "{:?}", auth_reply.errors);
    assert_eq!(auth_reply.admissions.len(), 3);

    // 1. Revoked IAM causes InlineCommit to refuse with Denied and leave the
    //    original uncommitted.
    fixture
        .db
        .revoke_membership("user", fixture.user_id, "instance")
        .await
        .unwrap();
    let denied_receipt = fixture.sign_receipt(
        &auth_reply.admissions[0],
        COMMITTED_HEAD_ETAG,
        &"5".repeat(64),
    );
    let denied_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Commit {
                receipts: vec![denied_receipt],
            },
            11,
        )
        .await;
    assert!(denied_reply.sessions.is_empty());
    assert_eq!(denied_reply.errors.len(), 1);
    assert_eq!(
        denied_reply.errors[0].item_id,
        auth_reply.admissions[0].session_id
    );
    assert_eq!(denied_reply.errors[0].code, DirectItemErrorCode::Denied);
    assert_eq!(
        fixture
            .db
            .direct_inline_object("deployment-1", &auth_reply.admissions[0].session_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        DirectInlineState::Authorized
    );

    // Restore membership for the remaining checks.
    fixture
        .db
        .grant_membership("user", fixture.user_id, "instance", "owner")
        .await
        .unwrap();

    // 2. Expired admission is refused by authorize_session(InlineCommit).
    let second = fixture
        .db
        .direct_inline_object("deployment-1", &auth_reply.admissions[1].session_id)
        .await
        .unwrap()
        .unwrap();
    let expired_now = i64::try_from(second.admission.expires_at.get()).unwrap();
    let mut expired_ctx = fixture.inline_context(12);
    expired_ctx.issued_at = WireInteger::new(second.admission.expires_at.get());
    expired_ctx.expires_at = WireInteger::new(second.admission.expires_at.get() + 30);
    expired_ctx.foreground.issued_at = expired_ctx.issued_at;
    expired_ctx.foreground.expires_at = expired_ctx.expires_at;
    let expired_err = fixture
        .authority
        .authorize_session(
            &fixture.claims,
            &expired_ctx,
            &second.session_record(),
            DirectLogicalAction::Complete,
            Some(DirectPositiveMetadataPhase::InlineCommit),
            expired_now,
        )
        .await
        .unwrap_err();
    assert_eq!(expired_err.to_string(), "direct original admission expired");

    // 3. Topology drift (placement version bump) causes InlineCommit to fail
    //    closed and leave the original uncommitted.
    let current_placement = fixture
        .db
        .surface_placement(fixture.placement_id)
        .await
        .unwrap()
        .unwrap();
    fixture
        .db
        .update_surface_placement(
            fixture.placement_id,
            &UpdateSurfacePlacementSpec {
                expected_version: current_placement.resource_version,
                desired_state: current_placement.desired_state,
                desired_read_enabled: current_placement.desired_read_enabled,
                read_order: current_placement.read_order + 1,
            },
        )
        .await
        .unwrap();
    let drifted_receipt = fixture.sign_receipt(
        &auth_reply.admissions[2],
        COMMITTED_MAIN_ETAG,
        &"5".repeat(64),
    );
    let drifted_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Commit {
                receipts: vec![drifted_receipt],
            },
            13,
        )
        .await;
    assert!(drifted_reply.sessions.is_empty());
    assert_eq!(drifted_reply.errors.len(), 1);
    assert_eq!(
        drifted_reply.errors[0].item_id,
        auth_reply.admissions[2].session_id
    );
    assert_eq!(
        drifted_reply.errors[0].code,
        DirectItemErrorCode::Unavailable
    );
    assert_eq!(
        fixture
            .db
            .direct_inline_object("deployment-1", &auth_reply.admissions[2].session_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        DirectInlineState::Authorized
    );
}

#[tokio::test]
async fn inline_commit_phase_fails_closed_on_invalid_shape_and_staged_commit_rejects_inline_record()
{
    let fixture = InlineFixture::setup(&[("HEAD", "7")]).await;
    let auth_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: fixture.intents.clone(),
            },
            20,
        )
        .await;
    assert!(auth_reply.errors.is_empty(), "{:?}", auth_reply.errors);
    let record = fixture
        .db
        .direct_inline_object("deployment-1", &auth_reply.admissions[0].session_id)
        .await
        .unwrap()
        .unwrap();
    let valid_session = record.session_record();
    let now = fixture.authority.current_time().unwrap();
    let ctx = fixture.inline_context(21);

    // Staged DirectPositiveMetadataPhase::Commit remains strictly fail-closed
    // for non-post_permit records such as inline projections.
    let staged_err = fixture
        .authority
        .authorize_session(
            &fixture.claims,
            &ctx,
            &valid_session,
            DirectLogicalAction::Complete,
            Some(DirectPositiveMetadataPhase::Commit),
            now,
        )
        .await
        .unwrap_err();
    assert_eq!(
        staged_err.to_string(),
        "direct held-positive metadata original absent"
    );

    // DirectPositiveMetadataPhase::InlineCommit accepts the exact inline shape.
    fixture
        .authority
        .authorize_session(
            &fixture.claims,
            &ctx,
            &valid_session,
            DirectLogicalAction::Complete,
            Some(DirectPositiveMetadataPhase::InlineCommit),
            now,
        )
        .await
        .unwrap();

    // Non-Complete actions fail closed even for Abort.
    for action in [
        DirectLogicalAction::Status,
        DirectLogicalAction::Abort,
        DirectLogicalAction::GrantParts,
        DirectLogicalAction::ReportParts,
    ] {
        let err = fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &valid_session,
                action,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "direct inline commit original absent",
            "{action:?}"
        );
    }

    // Any non-Creating state fails closed, including Committed and Aborted.
    for state in [
        DirectSessionState::StagedVerified,
        DirectSessionState::Promoting,
        DirectSessionState::Committed,
        DirectSessionState::Aborting,
        DirectSessionState::BlockedUnknown,
        DirectSessionState::Aborted,
    ] {
        let mut bad = valid_session.clone();
        bad.state = state;
        let err = fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &bad,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "direct inline commit original absent",
            "{state:?}"
        );
    }

    // Non-Publication owners fail closed.
    for owner in [
        DirectSqlOwner::Oci,
        DirectSqlOwner::Cache {
            cache_id: 1,
            ticket_id: "ticket-1".into(),
        },
    ] {
        let mut bad = valid_session.clone();
        bad.owner = owner.clone();
        let err = fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &bad,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "direct inline commit original absent",
            "{owner:?}"
        );
    }

    // Non-Visibility dependency phases fail closed.
    for phase in [
        None,
        Some(DirectDependencyPhase::Content),
        Some(DirectDependencyPhase::LeafMetadata),
    ] {
        let mut bad = valid_session.clone();
        bad.final_dependency_phase = phase;
        let err = fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &bad,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "direct inline commit original absent",
            "{phase:?}"
        );
    }

    // Presence of any staged lifecycle progress fails closed.
    let session_ref = DirectSessionRef {
        session_id: valid_session.admission.session_id.clone(),
        logical_fingerprint: valid_session.admission.logical_fingerprint.clone(),
    };
    let manifest = DirectManifestCommitment {
        placement: valid_session.admission.placements[0]
            .public_ref("deployment-1")
            .unwrap(),
        manifest_digest: "d".repeat(64),
        part_count: 1,
    };
    let complete_intent = DirectCompleteRequest {
        session: session_ref.clone(),
        operation_id: "c".repeat(64),
        expected_resource_version: WireInteger::new(1),
        manifests: vec![manifest.clone()],
    };
    let mut with_complete = valid_session.clone();
    with_complete.complete_intent = Some(complete_intent.clone());
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_complete,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut with_abort = valid_session.clone();
    with_abort.abort_intent = Some(DirectAbortRequest {
        session: session_ref.clone(),
        operation_id: "e".repeat(64),
        expected_resource_version: WireInteger::new(1),
    });
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_abort,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut with_stage = valid_session.clone();
    with_stage.stage_evidence = Some(DirectVerifiedStageEvidence {
        session_id: valid_session.admission.session_id.clone(),
        logical_fingerprint: valid_session.admission.logical_fingerprint.clone(),
        operation_id: complete_intent.operation_id.clone(),
        part_count: 1,
        sha256: valid_session.admission.intent.expected_sha256.clone(),
        byte_size: valid_session.admission.intent.byte_size,
        projection: None,
        placements: vec![DirectStagePlacementEvidence {
            placement: manifest.placement.clone(),
            manifest: manifest.clone(),
            verification_operation_id: "f".repeat(64),
            staging_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "v1".into(),
            },
        }],
    });
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_stage,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let selected = &valid_session.admission.placements[0];
    let baseline_binding = DirectDestinationBaselineBinding {
        deployment_id: "deployment-1".into(),
        session: session_ref.clone(),
        admission_expires_at: valid_session.admission.expires_at,
        complete_operation_id: complete_intent.operation_id.clone(),
        complete_intent_digest: complete_intent.fingerprint().unwrap(),
        placement: manifest.placement.clone(),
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
        reservation_operation_id: "1".repeat(64),
        reservation_nonce: "2".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let mut with_baseline = valid_session.clone();
    with_baseline.baselines = vec![DirectDestinationBaselineEvidence {
        binding: baseline_binding.clone(),
        observation_operation_id: "3".repeat(64),
        issued_at: WireInteger::new(u64::try_from(now).unwrap()),
        expires_at: valid_session.admission.expires_at,
        state: DirectDestinationBaselineState::Missing {},
    }];
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_baseline,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut with_completion_evidence = valid_session.clone();
    with_completion_evidence.completion_evidence = Some(DirectCompletionEvidence {
        session_id: valid_session.admission.session_id.clone(),
        logical_fingerprint: valid_session.admission.logical_fingerprint.clone(),
        operation_id: complete_intent.operation_id.clone(),
        part_count: 1,
        sha256: valid_session.admission.intent.expected_sha256.clone(),
        byte_size: valid_session.admission.intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: selected.placement_id,
            placement_resource_version: selected.placement_resource_version,
            write_spec_version: selected.write_spec_version,
            binding_id: selected.binding_id,
            binding_resource_version: selected.binding_resource_version,
            binding_write_revision: selected.binding_write_revision,
            manifest: manifest.clone(),
            promotion_operation_id: "4".repeat(64),
            staging_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "v1".into(),
            },
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "v2".into(),
            },
            final_etag: COMMITTED_HEAD_ETAG.into(),
        }],
    });
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_completion_evidence,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut with_final_guards = valid_session.clone();
    with_final_guards.final_guards = vec![DirectFinalGuardRecord {
        version: 1,
        reservation: baseline_binding,
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: session_ref,
            operation_id: complete_intent.operation_id.clone(),
            expected_resource_version: complete_intent.expected_resource_version,
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            manifest,
            protected_profile_digest: selected.protected_profile_digest.clone(),
        },
        sha256: valid_session.admission.intent.expected_sha256.clone(),
        byte_size: valid_session.admission.intent.byte_size,
        source_incarnation: DirectObjectIncarnation::ProviderVersion {
            version: "v1".into(),
        },
        final_incarnation: DirectObjectIncarnation::ProviderVersion {
            version: "v2".into(),
        },
        final_etag: COMMITTED_HEAD_ETAG.into(),
    }];
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_final_guards,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut with_promotion_deadline = valid_session.clone();
    with_promotion_deadline.promotion_deadline = Some(now + 300);
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &with_promotion_deadline,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    let mut wrong_resource_version = valid_session.clone();
    wrong_resource_version.resource_version = WireInteger::new(2);
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &wrong_resource_version,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    // Non-inline intent shapes fail closed before target resolution.
    for intent_phase in [
        DirectDependencyPhase::Content,
        DirectDependencyPhase::LeafMetadata,
    ] {
        let mut bad = valid_session.clone();
        bad.admission.intent.dependency_phase = intent_phase;
        assert_eq!(
            fixture
                .authority
                .authorize_session(
                    &fixture.claims,
                    &ctx,
                    &bad,
                    DirectLogicalAction::Complete,
                    Some(DirectPositiveMetadataPhase::InlineCommit),
                    now,
                )
                .await
                .unwrap_err()
                .to_string(),
            "direct inline commit original absent",
            "{intent_phase:?}"
        );
    }

    let mut oversized = valid_session.clone();
    oversized.admission.intent.byte_size = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES + 1);
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &oversized,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct inline commit original absent"
    );

    for non_publication_target in [
        DirectUploadTarget::CacheObject {
            cache_id: "cache-1".into(),
            path: "nar/source.nar".into(),
        },
        DirectUploadTarget::OciBlob {
            upload_id: "upload-1".into(),
        },
    ] {
        let mut bad = valid_session.clone();
        bad.admission.intent.target = non_publication_target.clone();
        assert_eq!(
            fixture
                .authority
                .authorize_session(
                    &fixture.claims,
                    &ctx,
                    &bad,
                    DirectLogicalAction::Complete,
                    Some(DirectPositiveMetadataPhase::InlineCommit),
                    now,
                )
                .await
                .unwrap_err()
                .to_string(),
            "direct inline commit original absent",
            "{non_publication_target:?}"
        );
    }

    // Scope mismatch fails closed.
    let mut wrong_scope = valid_session.clone();
    wrong_scope.owner_scope_key = "registry:00000000000000000000000000009999".into();
    assert_eq!(
        fixture
            .authority
            .authorize_session(
                &fixture.claims,
                &ctx,
                &wrong_scope,
                DirectLogicalAction::Complete,
                Some(DirectPositiveMetadataPhase::InlineCommit),
                now,
            )
            .await
            .unwrap_err()
            .to_string(),
        "direct original target scope changed"
    );
}

#[tokio::test]
async fn inline_authorize_deduplicates_publication_phase_while_enforcing_per_item_checks() {
    let fixture = InlineFixture::setup_with_legacy(
        &[
            ("HEAD", "1"),
            ("refs/heads/main", "2"),
            ("refs/heads/bad-manifest", "3"),
            ("refs/heads/bad-accounting", "4"),
            ("refs/heads/later", "5"),
        ],
        &["refs/heads/bad-accounting"],
    )
    .await;

    // Corrupt item 2's expected_sha256 relative to the admitted manifest.
    // Item 3 was pre-created without verified v7 accounting origin.
    let mut batch = fixture.intents[..4].to_vec();
    batch[2].expected_sha256 = "f".repeat(64);
    let bad_manifest_op = batch[2].client_operation_id.clone();
    let bad_accounting_op = batch[3].client_operation_id.clone();

    let reply = fixture
        .dispatch_inline(DirectInlineLogicalRequest::Authorize { intents: batch }, 10)
        .await;
    assert_eq!(
        reply.admissions.len(),
        2,
        "valid sibling pointers authorize"
    );
    assert_eq!(reply.permissions.len(), 2);
    assert_eq!(reply.errors.len(), 2);
    let error_ids: std::collections::BTreeSet<&str> = reply
        .errors
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    assert!(error_ids.contains(bad_manifest_op.as_str()));
    assert!(error_ids.contains(bad_accounting_op.as_str()));

    // Revoking Publish permission rejects the remaining item on the next
    // invocation rather than reusing any cached state.
    fixture
        .db
        .revoke_membership("user", fixture.user_id, "instance")
        .await
        .unwrap();
    let denied_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: vec![fixture.intents[4].clone()],
            },
            11,
        )
        .await;
    assert!(denied_reply.admissions.is_empty());
    assert_eq!(denied_reply.errors.len(), 1);
    assert_eq!(denied_reply.errors[0].code, DirectItemErrorCode::Denied);

    // Restoring permission and closing the publication phase still fails closed
    // on a fresh invocation.
    fixture
        .db
        .grant_membership("user", fixture.user_id, "instance", "owner")
        .await
        .unwrap();
    let now = fixture.authority.current_time().unwrap();
    assert!(
        fixture
            .db
            .advance_registry_publication(PUBLICATION_ID, "writing_pointers", "failed", now)
            .await
            .unwrap()
    );
    let closed_reply = fixture
        .dispatch_inline(
            DirectInlineLogicalRequest::Authorize {
                intents: vec![fixture.intents[4].clone()],
            },
            12,
        )
        .await;
    assert!(closed_reply.admissions.is_empty());
    assert_eq!(closed_reply.errors.len(), 1);
    assert_eq!(
        closed_reply.errors[0].item_id,
        fixture.intents[4].client_operation_id
    );
}
