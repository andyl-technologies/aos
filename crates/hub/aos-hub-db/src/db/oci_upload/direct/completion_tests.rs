//! Direct OCI completion, duplicate logical allocation and cold receipt provenance.

use super::*;
use crate::db::DirectSqlOwner;
use crate::db::NewSurfacePlacementSpec;
use crate::db::SurfaceTarget;
use crate::direct_upload::*;

async fn completion_contract(
    db: &Database,
    input: &BeginDirectOciUpload,
    index: u8,
    abort: bool,
) -> String {
    let mut input = input.clone();
    input.client_operation_id = hex::encode([index; 32]);
    let upload = db.begin_direct_oci_upload(&input).await.unwrap();
    db.reserve_direct_oci_source(&upload, input.now)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    let registry = db.registry_by_id(input.registry_id).await.unwrap().unwrap();
    let rows = db
        .list_surface_placements(SurfaceTarget::Registry(input.registry_id))
        .await
        .unwrap();
    let row = if let Some(row) = rows.first() {
        row.clone()
    } else {
        db.grant_consumer_scope(
            crate::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "test-direct-placement",
        )
        .await
        .unwrap();
        let row = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(input.registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "images".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(row.id, "ready", "complete", 1)
            .await
            .unwrap();
        db.bind_surface_placement_write_capability(row.id, 1)
            .await
            .unwrap();
        db.create_surface_write_authority(
            SurfaceTarget::Registry(input.registry_id),
            "direct-writer",
            row.id,
            row.resource_version,
            row.write_spec_version,
            1,
        )
        .await
        .unwrap();
        db.surface_placement(row.id).await.unwrap().unwrap()
    };
    let credential = |purpose: &str| DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: "managed-profile".into(),
        generation: WireInteger::new(1),
        secret_version_ref: "managed-profile:1".into(),
        credential_fingerprint: "a".repeat(64),
    };
    let placement = DirectPlacement {
        placement_id: WireInteger::new(row.id as u64),
        placement_resource_version: WireInteger::new(row.resource_version as u64),
        write_spec_version: WireInteger::new(row.write_spec_version as u64),
        binding_id: WireInteger::new(binding.id as u64),
        binding_resource_version: WireInteger::new(binding.resource_version as u64),
        binding_write_revision: WireInteger::new(1),
        final_key: format!("images/{}", oci_blob_object_key(input.expected_digest)),
        staging_prefix: ".aos-direct-upload".into(),
        private_stage_policy: DirectPrivateStagePolicyRef {
            policy_id: "private".into(),
            policy_digest: "b".repeat(64),
            namespace: "bucket".into(),
        },
        protected_profile_digest: "c".repeat(64),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        physical: DirectPhysicalContext::DeploymentR2 {
            deployment_id: input.deployment_id.clone(),
            bucket_namespace: "bucket".into(),
        },
        write_credential: credential("write"),
        read_credential: credential("read"),
        presign_credential: credential("presign"),
    };
    let mut admission = DirectUploadAdmission {
        session_id: format!("oci-final-{index}"),
        principal_id: upload.writer_id.clone(),
        actor_slot: input.actor.clone(),
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(input.expires_at as u64),
        placements: vec![placement.clone()],
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: input.client_operation_id.clone(),
            target: DirectUploadTarget::OciBlob {
                upload_id: upload.id.clone(),
            },
            expected_sha256: input.expected_digest.encoded(),
            byte_size: WireInteger::new(input.expected_size),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
    };
    admission.logical_fingerprint = admission.fingerprint(&input.deployment_id).unwrap();
    let mut exhausted_upload = upload.clone();
    exhausted_upload.resource_version = i64::MAX;
    assert!(
        Database::complete_direct_oci_upload_statements(
            &exhausted_upload,
            &admission,
            9000,
            row.id,
            input.now,
        )
        .is_err()
    );
    let scope = db
        .registry_authorization_scope(input.registry_id)
        .await
        .unwrap();
    let record = db
        .admit_direct_upload(
            &input.deployment_id,
            &admission,
            &scope,
            &DirectSqlOwner::Oci,
            input.now,
        )
        .await
        .unwrap();
    let exact = db
        .admit_direct_upload(
            &input.deployment_id,
            &admission,
            &scope,
            &DirectSqlOwner::Oci,
            input.now,
        )
        .await
        .unwrap();
    assert_eq!(exact, record);
    let mut alternate = admission.clone();
    alternate.session_id = format!("oci-alternate-{index}");
    alternate.intent.client_operation_id = "bb".repeat(32);
    alternate.logical_fingerprint = alternate.fingerprint(&input.deployment_id).unwrap();
    assert!(
        db.admit_direct_upload(
            &input.deployment_id,
            &alternate,
            &scope,
            &DirectSqlOwner::Oci,
            input.now
        )
        .await
        .is_err()
    );
    assert!(
        db.direct_upload_session(&input.deployment_id, &alternate.session_id)
            .await
            .unwrap()
            .is_none()
    );
    let overdue = input.expires_at + 1;
    assert!(db.expire_oci_upload(&upload.id, overdue).await.is_err());
    assert_eq!(db.expire_due_oci_uploads(overdue, 10).await.unwrap(), 0);
    assert!(
        db.cancel_oci_upload(
            &upload.id,
            &upload.writer_id,
            &upload.token_id,
            upload.resource_version,
            input.now
        )
        .await
        .is_err()
    );
    assert_eq!(
        db.direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &upload.id)
            .await
            .unwrap()
            .state,
        "active"
    );
    if abort {
        let intent = DirectAbortRequest {
            session: DirectSessionRef {
                session_id: admission.session_id.clone(),
                logical_fingerprint: admission.logical_fingerprint.clone(),
            },
            operation_id: "f".repeat(64),
            expected_resource_version: record.resource_version,
        };
        let pending = db
            .retain_direct_abort(&input.deployment_id, &intent, input.now)
            .await
            .unwrap();
        let unknown = DirectAbortEvidence {
            session: intent.session.clone(),
            operation_id: intent.operation_id.clone(),
            outcome: DirectAbortOutcome::Unknown,
            receipt_digest: None,
        };
        db.report_direct_abort_checked(
            &input.deployment_id,
            &pending,
            &unknown,
            Vec::new(),
            input.now,
        )
        .await
        .unwrap();
        let current = db
            .direct_upload_session(&input.deployment_id, &admission.session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.state, DirectSessionState::BlockedUnknown);
        assert!(db.expire_oci_upload(&upload.id, overdue).await.is_err());
        let evidence = DirectAbortEvidence {
            outcome: DirectAbortOutcome::Aborted,
            receipt_digest: Some("a".repeat(64)),
            ..unknown
        };
        let release = Database::abort_direct_oci_upload_statements(&upload, overdue).unwrap();
        let mut stale = current.clone();
        stale.resource_version = WireInteger::new(1);
        assert!(
            db.report_direct_abort_checked(
                &input.deployment_id,
                &stale,
                &evidence,
                release.clone(),
                overdue
            )
            .await
            .is_err()
        );
        assert_eq!(
            db.direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &upload.id)
                .await
                .unwrap()
                .state,
            "active"
        );
        db.report_direct_abort_checked(&input.deployment_id, &current, &evidence, release, overdue)
            .await
            .unwrap();
        assert_eq!(
            db.direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &upload.id)
                .await
                .unwrap()
                .state,
            "cancelled"
        );
        return upload.id;
    }
    let complete = DirectCompleteRequest {
        session: DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        },
        operation_id: "d".repeat(64),
        expected_resource_version: record.resource_version,
        manifests: vec![DirectManifestCommitment {
            placement: placement.public_ref(&input.deployment_id).unwrap(),
            manifest_digest: "e".repeat(64),
            part_count: 1,
        }],
    };
    let record = db
        .retain_direct_complete(
            &input.deployment_id,
            &admission.session_id,
            &complete,
            input.now,
        )
        .await
        .unwrap();
    let incarnation = DirectObjectIncarnation::ProviderVersion {
        version: format!("source-{index}"),
    };
    let stage = DirectVerifiedStageEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        placements: vec![DirectStagePlacementEvidence {
            placement: complete.manifests[0].placement.clone(),
            manifest: complete.manifests[0].clone(),
            verification_operation_id: "f".repeat(64),
            staging_incarnation: incarnation.clone(),
        }],
        projection: None,
    };
    db.retain_direct_verified_stage(
        &input.deployment_id,
        &record,
        &stage,
        DirectDependencyPhase::Content,
        input.now,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let promotion = direct_destination_promotion_operation_id(
        &complete.session,
        placement.placement_id,
        &complete.operation_id,
    )
    .unwrap();
    let evidence = DirectCompletionEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: complete.manifests[0].clone(),
            promotion_operation_id: promotion.clone(),
            staging_incarnation: incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "same-immutable-final".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: input.deployment_id.clone(),
            session: complete.session.clone(),
            admission_expires_at: admission.expires_at,
            complete_operation_id: complete.operation_id.clone(),
            complete_intent_digest: complete.fingerprint().unwrap(),
            placement: complete.manifests[0].placement.clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: promotion,
            reservation_nonce: hex::encode([index; 32]),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete.session.clone(),
            operation_id: complete.operation_id.clone(),
            expected_resource_version: complete.expected_resource_version,
            complete_intent_digest: complete.fingerprint().unwrap(),
            manifest: complete.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: stage.sha256.clone(),
        byte_size: stage.byte_size,
        source_incarnation: incarnation,
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: "\"final-etag\"".into(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(input.now as u64),
        expires_at: WireInteger::new((input.now + 30) as u64),
        state: DirectDestinationBaselineState::Missing {},
    };
    db.retain_direct_baselines(
        &input.deployment_id,
        &record,
        &[baseline],
        Vec::new(),
        Vec::new(),
        input.now,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let object = db
        .surface_object_named(
            SurfaceTarget::Registry(input.registry_id),
            &oci_blob_object_key(input.expected_digest),
        )
        .await
        .unwrap();
    let object_id = object.map_or(9000, |object| object.id);
    let mut plan = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            row.id,
            input.expected_digest,
            input.expected_size,
            "\"final-etag\"",
            input.now,
            object_id,
        )
        .await
        .unwrap();
    plan.extend(
        Database::complete_direct_oci_upload_statements(
            &upload, &admission, object_id, row.id, input.now,
        )
        .unwrap(),
    );

    // A lost final CAS must roll back physical catalogue and all logical quota effects.
    let mut stale = record.clone();
    stale.resource_version = WireInteger::new(1);
    assert!(
        db.commit_direct_upload(
            &input.deployment_id,
            &stale,
            &evidence,
            &[guard.clone()],
            plan.clone(),
            input.now
        )
        .await
        .is_err()
    );
    assert_eq!(
        db.direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &upload.id)
            .await
            .unwrap()
            .state,
        "active"
    );
    db.commit_direct_upload(
        &input.deployment_id,
        &record,
        &evidence,
        &[guard],
        plan,
        input.now,
    )
    .await
    .unwrap();
    let complete = db
        .oci_upload(&upload.id, &upload.writer_id, &upload.token_id, input.now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(complete.state, "complete");
    assert_eq!(complete.uploaded_size, 0);
    assert_eq!(complete.sha256.total_bytes, 0);
    assert_eq!(
        complete.authenticated_source_bytes,
        Some(input.expected_size)
    );
    assert_eq!(
        complete.authenticated_source_sha256,
        Some(input.expected_digest)
    );
    upload.id
}

#[tokio::test]
async fn guarded_completion_restarts_and_deduplicates_real_logical_accounting() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("direct-completion.db");
    let (db, input) = fixture_with_database(Database::open(&path).await.unwrap()).await;
    let first = completion_contract(&db, &input, 2, false).await;
    let second = completion_contract(&db, &input, 3, false).await;
    assert_ne!(first, second);
    let org = db
        .registry_by_id(input.registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    let usage = db.org_usage(org).await.unwrap();
    assert_eq!(usage.used_bytes, input.expected_size as i64);
    assert_eq!(usage.object_count, 1);
    drop(db);

    let db = Database::open(&path).await.unwrap();
    for id in [first, second] {
        let upload = db
            .direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &id)
            .await
            .unwrap();
        assert_eq!(upload.state, "complete");
        assert_eq!(upload.uploaded_size, 0);
        assert_eq!(upload.authenticated_source_bytes, Some(input.expected_size));
    }
}

#[tokio::test]
async fn unknown_effect_preserves_quota_and_positive_abort_releases_atomically_after_expiry() {
    let (db, input) = fixture().await;
    completion_contract(&db, &input, 4, true).await;
    let org = db
        .registry_by_id(input.registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    let usage = db.org_usage(org).await.unwrap();
    assert_eq!(usage.used_bytes, 0);
    assert_eq!(usage.object_count, 0);
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_direct_completion_deduplication_and_abort_accounting() {
    let Ok(url) = std::env::var("AOS_HUB_DIRECT_OCI_TEST_PG_URL") else {
        return;
    };
    let (db, input) = fixture_with_database(Database::connect(&url).await.unwrap()).await;
    let first = completion_contract(&db, &input, 2, false).await;
    let second = completion_contract(&db, &input, 3, false).await;
    completion_contract(&db, &input, 4, true).await;
    let org = db
        .registry_by_id(input.registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    let usage = db.org_usage(org).await.unwrap();
    assert_eq!(usage.used_bytes, input.expected_size as i64);
    assert_eq!(usage.object_count, 1);
    drop(db);

    let db = Database::connect(&url).await.unwrap();
    for id in [first, second] {
        let upload = db
            .direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &id)
            .await
            .unwrap();
        assert_eq!(upload.state, "complete");
        assert_eq!(upload.uploaded_size, 0);
        assert_eq!(upload.authenticated_source_bytes, Some(input.expected_size));
    }
}

#[tokio::test]
async fn native_oci_source_requires_committed_exact_owner_and_materialization() {
    let (db, input) = fixture().await;
    let upload = db.begin_direct_oci_upload(&input).await.unwrap();
    let mut completed = upload.clone();
    completed.state = "complete".into();
    completed.final_digest = Some(input.expected_digest);
    completed.authenticated_source_sha256 = Some(input.expected_digest);
    completed.authenticated_source_bytes = Some(input.expected_size);
    completed.materialization_placement_id = Some(10);
    completed.materialization_binding_id = Some(20);

    assert!(db.validate_direct_oci_source(&completed).await.is_err());

    let mut proof = crate::db::NativeDirectUploadRecord {
        session_id: "native-source-proof".into(),
        deployment_id: input.deployment_id.clone(),
        principal_id: upload.writer_id.clone(),
        client_operation_id: input.client_operation_id.clone(),
        oci_upload_id: Some(upload.id.clone()),
        state: "verified".into(),
        source_sha256: input.expected_digest.encoded(),
        declared_size: input.expected_size as i64,
        verified_sha256: Some(input.expected_digest.encoded()),
        verified_size: Some(input.expected_size as i64),
        materialization_placement_id: Some(10),
        materialization_binding_id: Some(20),
        state_json: "{}".into(),
        resource_version: 1,
    };
    db.create_native_direct_upload(&proof).await.unwrap();
    assert!(db.validate_direct_oci_source(&completed).await.is_err());

    proof.state = "committed".into();
    proof.resource_version = 2;
    db.replace_native_direct_upload(&proof, 1, Vec::new())
        .await
        .unwrap();
    db.validate_direct_oci_source(&completed).await.unwrap();

    completed.materialization_binding_id = Some(21);
    assert!(db.validate_direct_oci_source(&completed).await.is_err());
    completed.materialization_binding_id = Some(20);
    completed.writer_id = "another-account".into();
    assert!(db.validate_direct_oci_source(&completed).await.is_err());
}

#[tokio::test]
async fn direct_oci_existing_object_presence_bumps_epoch_and_enforces_lock_and_fence() {
    let (db, input) = fixture().await;
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    let registry = db.registry_by_id(input.registry_id).await.unwrap().unwrap();
    let placement = if let Some(existing) = db
        .list_surface_placements(SurfaceTarget::Registry(input.registry_id))
        .await
        .unwrap()
        .into_iter()
        .next()
    {
        existing
    } else {
        db.grant_consumer_scope(
            crate::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &registry.owner_scope_key,
            "instance_default",
            "system:test",
            "test-direct-placement",
        )
        .await
        .unwrap();
        let row = db
            .create_surface_placement(&NewSurfacePlacementSpec {
                surface: SurfaceTarget::Registry(input.registry_id),
                name: "primary".into(),
                binding_id: binding.id,
                prefix: "images".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();
        db.observe_surface_placement(row.id, "ready", "complete", 1)
            .await
            .unwrap();
        db.bind_surface_placement_write_capability(row.id, 1)
            .await
            .unwrap();
        db.create_surface_write_authority(
            SurfaceTarget::Registry(input.registry_id),
            "direct-writer",
            row.id,
            row.resource_version,
            row.write_spec_version,
            1,
        )
        .await
        .unwrap();
        db.surface_placement(row.id).await.unwrap().unwrap()
    };
    let evidence = db
        .record_oci_uploaded_object(
            input.registry_id,
            placement.id,
            input.expected_digest,
            input.expected_size,
            "\"dedup-etag\"",
            input.now,
        )
        .await
        .unwrap();

    let epoch_before: i64 = db
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![input.registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();

    let stmts = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            placement.id,
            input.expected_digest,
            input.expected_size,
            "\"dedup-etag\"",
            input.now + 1,
            evidence.surface_object_id,
        )
        .await
        .unwrap();
    db.backend.checked_batch(&stmts).await.unwrap();

    let epoch_after: i64 = db
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![input.registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        epoch_after,
        epoch_before + 1,
        "existing-object direct presence must advance mutation_epoch (OCI-2)"
    );

    // Fails closed under an active GC registry lock.
    let run_digest = Sha256Digest::digest(b"direct-oci2-lock").to_string();
    db.backend
        .execute(
            "INSERT INTO oci_gc_runs
               (id, registry_id, actor_id, plan_idempotency_key,
                apply_idempotency_key, state, captured_mutation_epoch,
                applied_mutation_epoch, policy_resource_version, policy_digest,
                root_set_digest, placement_inventory_digest, topology_digest,
                plan_digest, confirmation_hash, inventory_object_count,
                inventory_byte_size, reachable_object_count, planned_bytes,
                planned_objects, deleted_object_count, deleted_byte_size,
                placement_action_count, expires_at, created_at, applied_at,
                finished_at, last_error, resource_version)
             VALUES ('direct-oci2-lock', ?1, 'op', 'direct-oci2-lock', 'apply-1',
                     'applying', ?2, ?2, 0, ?3, ?3, ?3, ?3, ?3, ?3, 0, 0, 0, 0,
                     0, 0, 0, 0, ?4, 1, 2, NULL, NULL, 1)",
            &vals![input.registry_id, epoch_after, run_digest, input.now + 500],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'direct-oci2-lock', ?2)",
            &vals![input.registry_id, input.now + 2],
        )
        .await
        .unwrap();
    let locked_stmts = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            placement.id,
            input.expected_digest,
            input.expected_size,
            "\"dedup-etag\"",
            input.now + 2,
            evidence.surface_object_id,
        )
        .await
        .unwrap();
    assert!(db.backend.checked_batch(&locked_stmts).await.is_err());

    // Fails closed under a collecting purge fence.
    db.backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![input.registry_id],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO oci_registry_purge_fences
               (registry_id, actor_id, idempotency_key,
                registry_resource_version, captured_mutation_epoch,
                state, created_at, aborted_at, resource_version)
             VALUES (?1, 'op', 'direct-oci2-fence', 1, ?2, 'collecting', ?3, NULL, 1)",
            &vals![input.registry_id, epoch_after, input.now + 3],
        )
        .await
        .unwrap();
    let fenced_stmts = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            placement.id,
            input.expected_digest,
            input.expected_size,
            "\"dedup-etag\"",
            input.now + 3,
            evidence.surface_object_id,
        )
        .await
        .unwrap();
    assert!(db.backend.checked_batch(&fenced_stmts).await.is_err());
}

#[tokio::test]
async fn direct_oci_reupload_with_different_etag_refreshes_placement_without_double_charging() {
    let (db, input) = fixture().await;
    let first = completion_contract(&db, &input, 5, false).await;

    // Re-upload the exact same digest + size whose server-side multipart copy
    // yields a different strong ETag (e.g. 64 MiB UploadPartCopy `"-10"`
    // replacing an earlier 8 MiB `"-80"` upload) and complete the full direct
    // upload session.
    let mut second_input = input.clone();
    second_input.client_operation_id = hex::encode([6u8; 32]);
    let upload = db.begin_direct_oci_upload(&second_input).await.unwrap();
    db.reserve_direct_oci_source(&upload, second_input.now + 1)
        .await
        .unwrap();
    let row = db
        .list_surface_placements(SurfaceTarget::Registry(input.registry_id))
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    let existing = db
        .surface_object_named(
            SurfaceTarget::Registry(input.registry_id),
            &oci_blob_object_key(input.expected_digest),
        )
        .await
        .unwrap()
        .unwrap();
    let credential = |purpose: &str| DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: "managed-profile".into(),
        generation: WireInteger::new(1),
        secret_version_ref: "managed-profile:1".into(),
        credential_fingerprint: "a".repeat(64),
    };
    let placement = DirectPlacement {
        placement_id: WireInteger::new(row.id as u64),
        placement_resource_version: WireInteger::new(row.resource_version as u64),
        write_spec_version: WireInteger::new(row.write_spec_version as u64),
        binding_id: WireInteger::new(binding.id as u64),
        binding_resource_version: WireInteger::new(binding.resource_version as u64),
        binding_write_revision: WireInteger::new(1),
        final_key: format!("images/{}", oci_blob_object_key(input.expected_digest)),
        staging_prefix: ".aos-direct-upload".into(),
        private_stage_policy: DirectPrivateStagePolicyRef {
            policy_id: "private".into(),
            policy_digest: "b".repeat(64),
            namespace: "bucket".into(),
        },
        protected_profile_digest: "c".repeat(64),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        physical: DirectPhysicalContext::DeploymentR2 {
            deployment_id: input.deployment_id.clone(),
            bucket_namespace: "bucket".into(),
        },
        write_credential: credential("write"),
        read_credential: credential("read"),
        presign_credential: credential("presign"),
    };
    let mut admission = DirectUploadAdmission {
        session_id: "oci-refreshed-etag".into(),
        principal_id: upload.writer_id.clone(),
        actor_slot: input.actor.clone(),
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(input.expires_at as u64),
        placements: vec![placement.clone()],
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: second_input.client_operation_id.clone(),
            target: DirectUploadTarget::OciBlob {
                upload_id: upload.id.clone(),
            },
            expected_sha256: input.expected_digest.encoded(),
            byte_size: WireInteger::new(input.expected_size),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
    };
    admission.logical_fingerprint = admission.fingerprint(&input.deployment_id).unwrap();
    let scope = db
        .registry_authorization_scope(input.registry_id)
        .await
        .unwrap();
    let record = db
        .admit_direct_upload(
            &input.deployment_id,
            &admission,
            &scope,
            &DirectSqlOwner::Oci,
            second_input.now + 1,
        )
        .await
        .unwrap();
    let complete = DirectCompleteRequest {
        session: DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        },
        operation_id: "d".repeat(64),
        expected_resource_version: record.resource_version,
        manifests: vec![DirectManifestCommitment {
            placement: placement.public_ref(&input.deployment_id).unwrap(),
            manifest_digest: "e".repeat(64),
            part_count: 1,
        }],
    };
    let record = db
        .retain_direct_complete(
            &input.deployment_id,
            &admission.session_id,
            &complete,
            second_input.now + 1,
        )
        .await
        .unwrap();
    let incarnation = DirectObjectIncarnation::ProviderVersion {
        version: "source-refreshed".into(),
    };
    let stage = DirectVerifiedStageEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        placements: vec![DirectStagePlacementEvidence {
            placement: complete.manifests[0].placement.clone(),
            manifest: complete.manifests[0].clone(),
            verification_operation_id: "f".repeat(64),
            staging_incarnation: incarnation.clone(),
        }],
        projection: None,
    };
    db.retain_direct_verified_stage(
        &input.deployment_id,
        &record,
        &stage,
        DirectDependencyPhase::Content,
        second_input.now + 1,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let promotion = direct_destination_promotion_operation_id(
        &complete.session,
        placement.placement_id,
        &complete.operation_id,
    )
    .unwrap();
    let new_etag = "\"refreshed-64m-etag-10\"";
    let evidence = DirectCompletionEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: complete.manifests[0].clone(),
            promotion_operation_id: promotion.clone(),
            staging_incarnation: incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-refreshed-64m".into(),
            },
            final_etag: new_etag.into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: input.deployment_id.clone(),
            session: complete.session.clone(),
            admission_expires_at: admission.expires_at,
            complete_operation_id: complete.operation_id.clone(),
            complete_intent_digest: complete.fingerprint().unwrap(),
            placement: complete.manifests[0].placement.clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: promotion,
            reservation_nonce: hex::encode([6u8; 32]),
            reservation_revision: WireInteger::new(2),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete.session.clone(),
            operation_id: complete.operation_id.clone(),
            expected_resource_version: complete.expected_resource_version,
            complete_intent_digest: complete.fingerprint().unwrap(),
            manifest: complete.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: stage.sha256.clone(),
        byte_size: stage.byte_size,
        source_incarnation: incarnation,
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: new_etag.into(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new((second_input.now + 1) as u64),
        expires_at: WireInteger::new((second_input.now + 30) as u64),
        state: DirectDestinationBaselineState::Missing {},
    };
    db.retain_direct_baselines(
        &input.deployment_id,
        &record,
        &[baseline],
        Vec::new(),
        Vec::new(),
        second_input.now + 1,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();

    let mut plan = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            row.id,
            input.expected_digest,
            input.expected_size,
            new_etag,
            second_input.now + 10,
            existing.id,
        )
        .await
        .unwrap();
    plan.extend(
        Database::complete_direct_oci_upload_statements(
            &upload,
            &admission,
            existing.id,
            row.id,
            second_input.now + 10,
        )
        .unwrap(),
    );
    db.commit_direct_upload(
        &input.deployment_id,
        &record,
        &evidence,
        &[guard],
        plan,
        second_input.now + 10,
    )
    .await
    .unwrap();

    let stored_etag: String = db
        .backend
        .query_opt(
            "SELECT etag FROM object_placements
             WHERE surface_object_id = ?1 AND placement_id = ?2",
            &vals![existing.id, row.id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(stored_etag, new_etag);

    // Quota remains charged for one unique blob despite the refreshed ETag.
    let org = db
        .registry_by_id(input.registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    let usage = db.org_usage(org).await.unwrap();
    assert_eq!(usage.used_bytes, input.expected_size as i64);
    assert_eq!(usage.object_count, 1);
    assert_ne!(first, upload.id);
}

#[tokio::test]
async fn direct_oci_held_positive_commit_succeeds_after_upload_expiry() {
    let (db, input) = fixture().await;
    let mut late_input = input.clone();
    late_input.client_operation_id = hex::encode([7u8; 32]);
    let upload = db.begin_direct_oci_upload(&late_input).await.unwrap();
    db.reserve_direct_oci_source(&upload, late_input.now)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    let registry = db
        .registry_by_id(late_input.registry_id)
        .await
        .unwrap()
        .unwrap();
    db.grant_consumer_scope(
        crate::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &registry.owner_scope_key,
        "instance_default",
        "system:test",
        "test-direct-placement",
    )
    .await
    .unwrap();
    let row = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(late_input.registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "images".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(row.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(row.id, 1)
        .await
        .unwrap();
    db.create_surface_write_authority(
        SurfaceTarget::Registry(late_input.registry_id),
        "direct-writer",
        row.id,
        row.resource_version,
        row.write_spec_version,
        1,
    )
    .await
    .unwrap();
    let row = db.surface_placement(row.id).await.unwrap().unwrap();
    let credential = |purpose: &str| DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: "managed-profile".into(),
        generation: WireInteger::new(1),
        secret_version_ref: "managed-profile:1".into(),
        credential_fingerprint: "a".repeat(64),
    };
    let placement = DirectPlacement {
        placement_id: WireInteger::new(row.id as u64),
        placement_resource_version: WireInteger::new(row.resource_version as u64),
        write_spec_version: WireInteger::new(row.write_spec_version as u64),
        binding_id: WireInteger::new(binding.id as u64),
        binding_resource_version: WireInteger::new(binding.resource_version as u64),
        binding_write_revision: WireInteger::new(1),
        final_key: format!("images/{}", oci_blob_object_key(late_input.expected_digest)),
        staging_prefix: ".aos-direct-upload".into(),
        private_stage_policy: DirectPrivateStagePolicyRef {
            policy_id: "private".into(),
            policy_digest: "b".repeat(64),
            namespace: "bucket".into(),
        },
        protected_profile_digest: "c".repeat(64),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        physical: DirectPhysicalContext::DeploymentR2 {
            deployment_id: late_input.deployment_id.clone(),
            bucket_namespace: "bucket".into(),
        },
        write_credential: credential("write"),
        read_credential: credential("read"),
        presign_credential: credential("presign"),
    };
    let mut admission = DirectUploadAdmission {
        session_id: "oci-late-commit".into(),
        principal_id: upload.writer_id.clone(),
        actor_slot: late_input.actor.clone(),
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(late_input.expires_at as u64),
        placements: vec![placement.clone()],
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: late_input.client_operation_id.clone(),
            target: DirectUploadTarget::OciBlob {
                upload_id: upload.id.clone(),
            },
            expected_sha256: late_input.expected_digest.encoded(),
            byte_size: WireInteger::new(late_input.expected_size),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
    };
    admission.logical_fingerprint = admission.fingerprint(&late_input.deployment_id).unwrap();
    let scope = db
        .registry_authorization_scope(late_input.registry_id)
        .await
        .unwrap();
    let record = db
        .admit_direct_upload(
            &late_input.deployment_id,
            &admission,
            &scope,
            &DirectSqlOwner::Oci,
            late_input.now,
        )
        .await
        .unwrap();
    let complete = DirectCompleteRequest {
        session: DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        },
        operation_id: "d".repeat(64),
        expected_resource_version: record.resource_version,
        manifests: vec![DirectManifestCommitment {
            placement: placement.public_ref(&late_input.deployment_id).unwrap(),
            manifest_digest: "e".repeat(64),
            part_count: 1,
        }],
    };
    let record = db
        .retain_direct_complete(
            &late_input.deployment_id,
            &admission.session_id,
            &complete,
            late_input.now,
        )
        .await
        .unwrap();
    let incarnation = DirectObjectIncarnation::ProviderVersion {
        version: "source-late".into(),
    };
    let stage = DirectVerifiedStageEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        placements: vec![DirectStagePlacementEvidence {
            placement: complete.manifests[0].placement.clone(),
            manifest: complete.manifests[0].clone(),
            verification_operation_id: "f".repeat(64),
            staging_incarnation: incarnation.clone(),
        }],
        projection: None,
    };
    db.retain_direct_verified_stage(
        &late_input.deployment_id,
        &record,
        &stage,
        DirectDependencyPhase::Content,
        late_input.now,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&late_input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let promotion = direct_destination_promotion_operation_id(
        &complete.session,
        placement.placement_id,
        &complete.operation_id,
    )
    .unwrap();
    let evidence = DirectCompletionEvidence {
        session_id: admission.session_id.clone(),
        logical_fingerprint: admission.logical_fingerprint.clone(),
        operation_id: complete.operation_id.clone(),
        part_count: 1,
        sha256: admission.intent.expected_sha256.clone(),
        byte_size: admission.intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: complete.manifests[0].clone(),
            promotion_operation_id: promotion.clone(),
            staging_incarnation: incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-late".into(),
            },
            final_etag: "\"late-etag-1\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: late_input.deployment_id.clone(),
            session: complete.session.clone(),
            admission_expires_at: admission.expires_at,
            complete_operation_id: complete.operation_id.clone(),
            complete_intent_digest: complete.fingerprint().unwrap(),
            placement: complete.manifests[0].placement.clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: promotion,
            reservation_nonce: hex::encode([7u8; 32]),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete.session.clone(),
            operation_id: complete.operation_id.clone(),
            expected_resource_version: complete.expected_resource_version,
            complete_intent_digest: complete.fingerprint().unwrap(),
            manifest: complete.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: stage.sha256.clone(),
        byte_size: stage.byte_size,
        source_incarnation: incarnation,
        final_incarnation: evidence.placements[0].final_incarnation.clone(),
        final_etag: "\"late-etag-1\"".into(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(late_input.now as u64),
        expires_at: WireInteger::new((late_input.now + 30) as u64),
        state: DirectDestinationBaselineState::Missing {},
    };
    db.retain_direct_baselines(
        &late_input.deployment_id,
        &record,
        &[baseline],
        Vec::new(),
        Vec::new(),
        late_input.now,
    )
    .await
    .unwrap();
    let record = db
        .direct_upload_session(&late_input.deployment_id, &admission.session_id)
        .await
        .unwrap()
        .unwrap();

    // Commit strictly AFTER `upload.expires_at` using recovery lookup + post-permit SQL.
    let overdue = late_input.expires_at + 120;
    let recovered = db
        .direct_oci_upload_for_actor_recovery(
            &late_input.deployment_id,
            &late_input.actor,
            &upload.id,
        )
        .await
        .unwrap();
    let object_id = 9100;
    let mut plan = db
        .direct_oci_object_presence_statements(
            late_input.registry_id,
            row.id,
            late_input.expected_digest,
            late_input.expected_size,
            "\"late-etag-1\"",
            overdue,
            object_id,
        )
        .await
        .unwrap();
    plan.extend(
        Database::complete_direct_oci_upload_statements(
            &recovered, &admission, object_id, row.id, overdue,
        )
        .unwrap(),
    );
    db.commit_direct_upload(
        &late_input.deployment_id,
        &record,
        &evidence,
        &[guard],
        plan,
        overdue,
    )
    .await
    .unwrap();

    let settled = db
        .direct_oci_upload_for_actor_recovery(
            &late_input.deployment_id,
            &late_input.actor,
            &upload.id,
        )
        .await
        .unwrap();
    assert_eq!(settled.state, "complete");
}

fn assert_portable_placeholders(stmts: &[crate::backend::CheckedStatement], label: &str) {
    use crate::dialect::Dialect;

    for (index, stmt) in stmts.iter().enumerate() {
        let pg = Dialect::Postgres
            .translate(&stmt.statement.sql)
            .unwrap_or_else(|err| panic!("{label}[{index}] Postgres translate failed: {err}"));
        let mysql = Dialect::Mysql
            .translate(&stmt.statement.sql)
            .unwrap_or_else(|err| panic!("{label}[{index}] MySQL translate failed: {err}"));
        assert!(
            !mysql.sql.is_empty(),
            "{label}[{index}] empty MySQL translation"
        );

        let mut seen = std::collections::BTreeSet::new();
        let bytes = pg.sql.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                if end > start {
                    let num: usize = pg.sql[start..end].parse().unwrap();
                    seen.insert(num);
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
        let expected: std::collections::BTreeSet<usize> =
            (1..=stmt.statement.params.len()).collect();
        assert_eq!(
            seen,
            expected,
            "{label}[{index}] PostgreSQL placeholders {seen:?} must match contiguous 1..={} in SQL:\n{}",
            stmt.statement.params.len(),
            pg.sql
        );
    }
}

#[tokio::test]
async fn direct_oci_completion_sql_binds_contiguous_postgres_params_and_mysql_safe_etag_refresh() {
    let (db, input) = fixture().await;
    completion_contract(&db, &input, 8, false).await;

    let mut second_input = input.clone();
    second_input.client_operation_id = hex::encode([9u8; 32]);
    let upload = db.begin_direct_oci_upload(&second_input).await.unwrap();
    let row = db
        .list_surface_placements(SurfaceTarget::Registry(input.registry_id))
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    let existing = db
        .surface_object_named(
            SurfaceTarget::Registry(input.registry_id),
            &oci_blob_object_key(input.expected_digest),
        )
        .await
        .unwrap()
        .unwrap();

    // Verify `complete_oci_upload_statements` (`allow_expired = false`),
    // `complete_direct_oci_upload_statements` (`allow_expired = true`),
    // `complete_native_direct_oci_upload_statements` (`allow_expired = true`),
    // and both same-ETag and refreshed-ETag `direct_oci_object_presence_statements`
    // bind contiguous `$1..=$N` placeholders for PostgreSQL (preventing 42P18).
    let ordinary = Database::complete_oci_upload_statements(&CompleteOciUpload {
        upload_id: upload.id.clone(),
        writer_id: upload.writer_id.clone(),
        token_id: upload.token_id.clone(),
        expected_resource_version: upload.resource_version + 1,
        digest: input.expected_digest,
        byte_size: input.expected_size,
        surface_object_id: existing.id,
        placement_id: row.id,
        now: input.now,
    })
    .unwrap();
    assert_portable_placeholders(&ordinary, "complete_oci_upload_statements");

    let credential = |purpose: &str| DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: "managed-profile".into(),
        generation: WireInteger::new(1),
        secret_version_ref: "managed-profile:1".into(),
        credential_fingerprint: "a".repeat(64),
    };
    let placement = DirectPlacement {
        placement_id: WireInteger::new(row.id as u64),
        placement_resource_version: WireInteger::new(row.resource_version as u64),
        write_spec_version: WireInteger::new(row.write_spec_version as u64),
        binding_id: WireInteger::new(binding.id as u64),
        binding_resource_version: WireInteger::new(binding.resource_version as u64),
        binding_write_revision: WireInteger::new(1),
        final_key: format!("images/{}", oci_blob_object_key(input.expected_digest)),
        staging_prefix: ".aos-direct-upload".into(),
        private_stage_policy: DirectPrivateStagePolicyRef {
            policy_id: "private".into(),
            policy_digest: "b".repeat(64),
            namespace: "bucket".into(),
        },
        protected_profile_digest: "c".repeat(64),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        physical: DirectPhysicalContext::DeploymentR2 {
            deployment_id: input.deployment_id.clone(),
            bucket_namespace: "bucket".into(),
        },
        write_credential: credential("write"),
        read_credential: credential("read"),
        presign_credential: credential("presign"),
    };
    let mut admission = DirectUploadAdmission {
        session_id: "oci-placeholder-check".into(),
        principal_id: upload.writer_id.clone(),
        actor_slot: input.actor.clone(),
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(input.expires_at as u64),
        placements: vec![placement],
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: second_input.client_operation_id.clone(),
            target: DirectUploadTarget::OciBlob {
                upload_id: upload.id.clone(),
            },
            expected_sha256: input.expected_digest.encoded(),
            byte_size: WireInteger::new(input.expected_size),
            part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
    };
    admission.logical_fingerprint = admission.fingerprint(&input.deployment_id).unwrap();

    let direct = Database::complete_direct_oci_upload_statements(
        &upload,
        &admission,
        existing.id,
        row.id,
        input.expires_at + 60,
    )
    .unwrap();
    assert_portable_placeholders(&direct, "complete_direct_oci_upload_statements");

    let native = Database::complete_native_direct_oci_upload_statements(
        &upload,
        &input.deployment_id,
        "native-placeholder-check",
        existing.id,
        row.id,
        row.resource_version,
        binding.id,
        1,
        input.expires_at + 60,
    )
    .unwrap();
    assert_portable_placeholders(&native, "complete_native_direct_oci_upload_statements");

    let same_etag = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            row.id,
            input.expected_digest,
            input.expected_size,
            "\"final-etag\"",
            input.now + 5,
            existing.id,
        )
        .await
        .unwrap();
    assert_portable_placeholders(&same_etag, "direct_oci_object_presence_statements(same)");

    let refreshed_etag = db
        .direct_oci_object_presence_statements(
            input.registry_id,
            row.id,
            input.expected_digest,
            input.expected_size,
            "\"refreshed-portable-etag-10\"",
            input.now + 5,
            existing.id,
        )
        .await
        .unwrap();
    assert_portable_placeholders(
        &refreshed_etag,
        "direct_oci_object_presence_statements(refreshed)",
    );

    // Confirm the ETag-refresh UPDATE wraps its object_placements aggregate in a
    // derived table so MySQL does not reject it with ERROR 1093.
    let update_stmt = refreshed_etag
        .iter()
        .find(|stmt| stmt.statement.sql.contains("UPDATE object_placements"))
        .expect("refreshed ETag plan must update object_placements");
    assert!(
        update_stmt.statement.sql.contains("SELECT next_gen FROM (")
            && update_stmt
                .statement
                .sql
                .contains("AS placement_generations"),
        "UPDATE object_placements must wrap self-table subquery in a derived table:\n{}",
        update_stmt.statement.sql
    );
}

#[tokio::test]
async fn direct_oci_completion_survives_cleanup_and_replays_cleanly() {
    let (db, input) = fixture().await;
    let upload_id = completion_contract(&db, &input, 9, false).await;
    let mut replay_input = input.clone();
    replay_input.client_operation_id = hex::encode([9u8; 32]);

    let completed = db
        .oci_upload(
            &upload_id,
            &input.actor.principal_id(&input.deployment_id).unwrap(),
            &input.actor.principal_id(&input.deployment_id).unwrap(),
            input.now,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completed.state, "complete");
    assert_eq!(completed.cleanup_state, "complete");
    assert!(completed.authenticated_source_sha256.is_some());
    let expected_placement_id = completed.materialization_placement_id;
    let expected_binding_id = completed.materialization_binding_id;
    assert!(expected_placement_id.is_some());
    assert!(expected_binding_id.is_some());

    // Direct OCI uploads have no staging chunks and are already cleanup-complete.
    assert!(
        db.oci_upload_cleanup_candidates_at(input.now + 100_000, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Calling complete_oci_upload_cleanup on an already-complete direct upload
    // must preserve provenance pins so validate_direct_oci_source stays green.
    let after_noop_cleanup = db
        .complete_oci_upload_cleanup(&completed.id, completed.resource_version, input.now + 5)
        .await
        .unwrap();
    assert_eq!(
        after_noop_cleanup.materialization_placement_id,
        expected_placement_id
    );
    assert_eq!(
        after_noop_cleanup.materialization_binding_id,
        expected_binding_id
    );
    assert_eq!(
        after_noop_cleanup.resource_version,
        completed.resource_version
    );

    // Even if cleanup_state is forced back to 'pending', complete_oci_upload_cleanup
    // must still preserve materialization provenance pins for direct uploads.
    db.backend
        .execute(
            "UPDATE oci_upload_sessions
             SET cleanup_state = 'pending', cleanup_finished_at = NULL
             WHERE id = ?1",
            &vals![completed.id],
        )
        .await
        .unwrap();
    let after_forced_cleanup = db
        .complete_oci_upload_cleanup(&completed.id, completed.resource_version, input.now + 10)
        .await
        .unwrap();
    assert_eq!(after_forced_cleanup.cleanup_state, "complete");
    assert_eq!(
        after_forced_cleanup.materialization_placement_id,
        expected_placement_id
    );
    assert_eq!(
        after_forced_cleanup.materialization_binding_id,
        expected_binding_id
    );

    // Recovery lookup and allocation replay both run validate_direct_oci_source.
    let recovered = db
        .direct_oci_upload_for_actor_recovery(&input.deployment_id, &input.actor, &upload_id)
        .await
        .unwrap();
    assert_eq!(recovered.state, "complete");
    assert_eq!(
        recovered.materialization_placement_id,
        expected_placement_id
    );
    assert_eq!(recovered.materialization_binding_id, expected_binding_id);

    let replayed = db.begin_direct_oci_upload(&replay_input).await.unwrap();
    assert_eq!(replayed.id, upload_id);
    assert_eq!(replayed.state, "complete");
}
