//! Integration tests proving that terminal direct-upload history no longer
//! bricks resource deletion (`ON DELETE RESTRICT`) while active sessions
//! continue to fail closed as pre-delete blockers.

use super::*;
use crate::db::fixtures::direct_upload::{complete, original, stage};
use crate::db::{
    ApplyOciAdminMutation, BeginDirectOciUpload, GrantResource, NewBindingWriteRevision,
    NewSurfacePlacementSpec, OciRepositoryMutationOperation, PlanOciRepositoryMutation,
    PrepareRegistryDeletion, RegistryDeletionCommit, RegistryDeletionOutcome, SurfaceTarget,
};
use aos_oci_types::{RepositoryName, Sha256Digest};

fn fixture_credential(purpose: &str) -> DirectCredentialRevision {
    DirectCredentialRevision {
        purpose: purpose.into(),
        credential_id: "profile".into(),
        generation: WireInteger::new(1),
        secret_version_ref: "profile:1".into(),
        credential_fingerprint: "a".repeat(64),
    }
}

async fn seed_committed_cache_session(db: &Database) -> DirectUploadSessionRecord {
    let admitted = original(db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let stage_proof = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &stage_proof,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    let staged = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &staged.admission.placements[0];
    let complete_intent = staged.complete_intent.as_ref().unwrap();
    let completion = DirectCompletionEvidence {
        session_id: staged.admission.session_id.clone(),
        logical_fingerprint: staged.admission.logical_fingerprint.clone(),
        operation_id: complete_intent.operation_id.clone(),
        part_count: 1,
        sha256: stage_proof.sha256.clone(),
        byte_size: stage_proof.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: WireInteger::new(1),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(1),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            manifest: complete_intent.manifests[0].clone(),
            promotion_operation_id: direct_destination_promotion_operation_id(
                &complete_intent.session,
                WireInteger::new(1),
                &complete_intent.operation_id,
            )
            .unwrap(),
            staging_incarnation: stage_proof.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-version".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: "deployment".into(),
            session: complete_intent.session.clone(),
            admission_expires_at: staged.admission.expires_at,
            complete_operation_id: complete_intent.operation_id.clone(),
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            placement: placement.public_ref("deployment").unwrap(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: completion.placements[0].promotion_operation_id.clone(),
            reservation_nonce: "6".repeat(64),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete_intent.session.clone(),
            operation_id: complete_intent.operation_id.clone(),
            expected_resource_version: complete_intent.expected_resource_version,
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            manifest: complete_intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: completion.sha256.clone(),
        byte_size: completion.byte_size,
        source_incarnation: completion.placements[0].staging_incarnation.clone(),
        final_incarnation: completion.placements[0].final_incarnation.clone(),
        final_etag: completion.placements[0].final_etag.clone(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(12),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activate = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&admitted.admission.intent.expected_sha256),
        13,
    )
    .unwrap();
    db.retain_direct_baselines("deployment", &staged, &[baseline], Vec::new(), activate, 13)
        .await
        .unwrap();
    let baselined = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    let target = Database::complete_direct_cache_write_ticket_statements(
        &baselined,
        &completion,
        "deployment",
        ticket.resource_version,
        14,
    )
    .unwrap();
    db.commit_direct_upload("deployment", &baselined, &completion, &[guard], target, 14)
        .await
        .unwrap();

    // Mark the completed ticket covered by an inventory generation (and drop
    // unrelated fixture tickets) so cache/placement deletion guards are clean.
    db.backend
        .checked_batch(&[
            Statement::new(
                "UPDATE cache_write_tickets SET covered_inventory_generation = 1
                 WHERE ticket_id = 'cache-single-pre'",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "DELETE FROM cache_write_tickets WHERE ticket_id <> 'cache-single-pre'",
                vec![],
            )
            .unchecked(),
        ])
        .await
        .unwrap();

    db.direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn cache_deletion_blocked_while_direct_upload_active_then_succeeds_after_reap() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;

    // Remove unrelated fixture tickets so only the direct-upload ticket holds
    // the cache.
    db.backend
        .execute(
            "DELETE FROM cache_write_tickets WHERE ticket_id <> 'cache-single-pre'",
            &[],
        )
        .await
        .unwrap();

    // Active direct upload blocks soft-delete, identity tombstone, and hard-delete.
    assert!(!db.soft_delete_binary_cache(1, 9_999).await.unwrap());
    let cache = db.binary_cache_by_id(1).await.unwrap().unwrap();
    assert!(
        !db.delete_binary_cache_identity(1, cache.resource_version)
            .await
            .unwrap()
    );
    assert!(db.delete_binary_cache(1).await.is_err());

    // Reap the expired session -> state = 'aborted', ticket released.
    let expired = db
        .list_expired_direct_upload_sessions(100, 0, "", 16)
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert!(
        db.reap_expired_direct_upload_session(&expired[0], 100, 200)
            .await
            .unwrap()
    );

    // Now deleting the binary cache succeeds cleanly and removes direct-upload rows.
    assert!(db.delete_binary_cache(1).await.unwrap());
    assert!(db.binary_cache_by_id(1).await.unwrap().is_none());
    assert!(
        db.direct_upload_session("deployment", &admitted.admission.session_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cache_deletion_succeeds_after_committed_direct_upload_with_all_child_tables() {
    let db = Database::open_in_memory().await.unwrap();
    let committed = seed_committed_cache_session(&db).await;
    assert_eq!(committed.state, DirectSessionState::Committed);
    assert!(committed.completion_evidence.is_some());
    assert!(committed.stage_evidence.is_some());
    assert!(!committed.baselines.is_empty());

    // Previously ON DELETE RESTRICT on direct_upload_sessions,
    // direct_upload_session_placements, direct_upload_baselines, and receipt
    // tables permanently bricked cache deletion here.
    assert!(db.delete_binary_cache(1).await.unwrap());
    assert!(db.binary_cache_by_id(1).await.unwrap().is_none());
    assert!(
        db.direct_upload_session("deployment", &committed.admission.session_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn placement_and_binding_deletion_blocked_while_active_then_succeed_after_terminal_upload() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("del-topo-org", "Del Topo Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let user_id = db.create_user("topo@example.test", None).await.unwrap();
    let incarnation = db
        .principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
        .await
        .unwrap()
        .unwrap();
    let actor_slot = DirectActorSlot {
        kind: DirectActorKind::User,
        numeric_id: WireInteger::new(user_id as u64),
        incarnation,
    };

    // Create a non-default binding, credential, write revision, cache, and placement.
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:00000000000000000000000000000042",
            &org.stable_id,
            "custom-s3",
            "s3",
            None,
            Some("bucket-del"),
            Some("p"),
            Some("https"),
            Some("dns"),
            Some(b"s3.example.test"),
            Some(443),
            Some("us-east-1"),
            Some("private"),
        )
        .await
        .unwrap();
    let binding = db.binding(binding_id).await.unwrap().unwrap();
    let cred = db
        .set_binding_credential(binding.id, "write", "sec:1", &"1".repeat(64), "test")
        .await
        .unwrap();
    db.validate_binding_credential_revision(
        binding.id,
        "write",
        cred.generation,
        "valid",
        None,
        binding.resource_version,
    )
    .await
    .unwrap();
    let write_rev = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: cred.generation,
            writes_supported: true,
            conditional_writes_supported: false,
            capability_fingerprint: "cap-fp".into(),
            revision_fingerprint: "rev-fp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, write_rev.revision, "valid", None, None)
        .await
        .unwrap();
    db.set_current_binding_write_revision(binding.id, write_rev.revision, 1)
        .await
        .unwrap();

    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "del-cache",
            "Del Cache",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "p1".into(),
            binding_id: binding.id,
            prefix: "cache".into(),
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
    db.bind_surface_placement_write_capability(placement.id, write_rev.revision)
        .await
        .unwrap();
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::BinaryCache(cache_id),
            "cache-direct-writer",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            write_rev.revision,
        )
        .await
        .unwrap();
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    let binding = db.binding(binding.id).await.unwrap().unwrap();

    let ticket = db
        .begin_cache_write_ticket(
            "direct-topo-ticket",
            cache_id,
            placement.id,
            placement.resource_version,
            write_rev.revision,
            cred.generation,
            "nar/item.nar",
            128,
            "single",
            Some(org_id),
            0,
            0,
            100,
            10,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();

    let mut admission = DirectUploadAdmission {
        session_id: "direct-topo-session".into(),
        principal_id: actor_slot.principal_id("deployment").unwrap(),
        actor_slot,
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: "d".repeat(64),
            target: DirectUploadTarget::CacheObject {
                cache_id: cache.stable_id.clone(),
                path: "nar/item.nar".into(),
            },
            expected_sha256: "e".repeat(64),
            byte_size: WireInteger::new(128),
            part_size: WireInteger::new(8 * 1024 * 1024),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(100),
        placements: vec![DirectPlacement {
            placement_id: WireInteger::new(placement.id as u64),
            placement_resource_version: WireInteger::new(placement.resource_version as u64),
            write_spec_version: WireInteger::new(placement.write_spec_version as u64),
            binding_id: WireInteger::new(binding.id as u64),
            binding_resource_version: WireInteger::new(binding.resource_version as u64),
            binding_write_revision: WireInteger::new(write_rev.revision as u64),
            final_key: "cache/nar/item.nar".into(),
            staging_prefix: ".aos-direct-upload".into(),
            private_stage_policy: DirectPrivateStagePolicyRef {
                policy_id: "private".into(),
                policy_digest: "f".repeat(64),
                namespace: "bucket-del".into(),
            },
            protected_profile_digest: "0".repeat(64),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            physical: DirectPhysicalContext::DeploymentR2 {
                deployment_id: "deployment".into(),
                bucket_namespace: "bucket-del".into(),
            },
            write_credential: fixture_credential("write"),
            read_credential: fixture_credential("read"),
            presign_credential: fixture_credential("presign"),
        }],
    };
    admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
    db.admit_direct_upload(
        "deployment",
        &admission,
        &cache.scope_key,
        &DirectSqlOwner::Cache {
            cache_id,
            ticket_id: ticket.ticket_id.clone(),
        },
        10,
    )
    .await
    .unwrap();

    // While active, placement blockers report active_direct_upload = true and
    // delete_surface_placement refuses deletion.
    let blockers = db.surface_placement_blockers(placement.id).await.unwrap();
    assert!(blockers.active_direct_upload);
    assert!(blockers.prevents_deletion());
    assert!(
        !db.delete_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );

    // Binding blockers also include active direct upload sessions.
    let binding_blockers = db.binding_delete_blockers(binding.id).await.unwrap();
    assert!(
        binding_blockers
            .iter()
            .any(|b| b.contains("active direct upload"))
    );

    // Reap the expired session -> transitions to aborted and frees ticket.
    let expired = db
        .list_expired_direct_upload_sessions(100, 0, "", 16)
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert!(
        db.reap_expired_direct_upload_session(&expired[0], 100, 200)
            .await
            .unwrap()
    );

    // Placement blockers clear and delete_surface_placement succeeds cleanly
    // once the surface write authority is removed.
    let blockers = db.surface_placement_blockers(placement.id).await.unwrap();
    assert!(!blockers.active_direct_upload);
    assert!(
        db.remove_surface_write_authority(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            authority.observed_generation.unwrap(),
        )
        .await
        .unwrap()
    );
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    assert!(
        !db.delete_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );
    db.fixture_backend()
        .execute(
            "UPDATE surface_placements SET desired_state = 'draining' WHERE id = ?1",
            &[crate::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    assert!(
        db.delete_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );

    // Binding deletion also succeeds cleanly with no ON DELETE RESTRICT failure.
    let binding = db.binding(binding.id).await.unwrap().unwrap();
    assert!(
        db.binding_delete_blockers(binding.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.delete_topology_binding(
            binding.id,
            &binding.stable_id,
            &binding.owner_scope_key,
            binding.resource_version
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn registry_and_org_deletion_blocked_while_direct_upload_active_then_succeed_after_reap() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("del-reg-org", "Del Reg Org").await.unwrap();
    db.set_org_quota(
        org_id,
        &crate::db::OrgQuota {
            max_bytes: Some(1_000_000),
            max_objects: Some(100),
            max_registries: Some(10),
            max_tokens: Some(10),
        },
    )
    .await
    .unwrap();
    let user_id = db.create_user("regdel@example.test", None).await.unwrap();
    db.grant_membership("user", user_id, "instance", "owner")
        .await
        .unwrap();
    let (token_id, _) = db
        .create_token(
            aos_hub_model::domain::Principal::user(user_id),
            "instance",
            &[aos_hub_model::domain::Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let incarnation = db
        .principal_incarnation(aos_hub_model::domain::Principal::user(user_id))
        .await
        .unwrap()
        .unwrap();
    let actor_slot = DirectActorSlot {
        kind: DirectActorKind::User,
        numeric_id: WireInteger::new(user_id as u64),
        incarnation,
    };

    let registry_id = db
        .create_managed_registry(org_id, "", "del-reg", "private", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let binding = db
        .ensure_instance_default_binding("deployment_r2", None, Some("bucket"))
        .await
        .unwrap();
    db.grant_consumer_scope(
        GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &registry.owner_scope_key,
        "instance_default",
        "system:test",
        "del-reg-test",
    )
    .await
    .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "oci".into(),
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
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "reg-direct-writer",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            1,
        )
        .await
        .unwrap();
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();

    let repo_name = RepositoryName::parse("ns/app").unwrap();
    let repo = db
        .ensure_oci_repository(registry_id, &repo_name, 20)
        .await
        .unwrap();
    let digest_hex = "7".repeat(64);
    let digest = Sha256Digest::parse(&format!("sha256:{digest_hex}")).unwrap();
    let upload = db
        .begin_direct_oci_upload(&BeginDirectOciUpload {
            deployment_id: "deployment".into(),
            actor: actor_slot.clone(),
            client_operation_id: "8".repeat(64),
            registry_id,
            registry_stable_id: registry.stable_id.clone(),
            repository_id: repo.id,
            repository_name: "ns/app".into(),
            expected_digest: digest,
            expected_size: 4_096,
            authorization_token_id: token_id,
            expires_at: 100,
            now: 20,
        })
        .await
        .unwrap();
    db.reserve_direct_oci_source(&upload, 20).await.unwrap();

    let mut admission = DirectUploadAdmission {
        session_id: "reg-direct-session".into(),
        principal_id: upload.writer_id.clone(),
        actor_slot,
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: "8".repeat(64),
            target: DirectUploadTarget::OciBlob {
                upload_id: upload.id.clone(),
            },
            expected_sha256: digest_hex,
            byte_size: WireInteger::new(4_096),
            part_size: WireInteger::new(8 * 1024 * 1024),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
        logical_fingerprint: String::new(),
        expires_at: WireInteger::new(100),
        placements: vec![DirectPlacement {
            placement_id: WireInteger::new(placement.id as u64),
            placement_resource_version: WireInteger::new(placement.resource_version as u64),
            write_spec_version: WireInteger::new(placement.write_spec_version as u64),
            binding_id: WireInteger::new(binding.id as u64),
            binding_resource_version: WireInteger::new(binding.resource_version as u64),
            binding_write_revision: WireInteger::new(1),
            final_key: format!("oci/{}", crate::db::oci_blob_object_key(digest)),
            staging_prefix: ".aos-direct-upload".into(),
            private_stage_policy: DirectPrivateStagePolicyRef {
                policy_id: "private".into(),
                policy_digest: "d".repeat(64),
                namespace: "bucket".into(),
            },
            protected_profile_digest: "e".repeat(64),
            checksum_algorithm: DirectChecksumAlgorithm::Sha256,
            physical: DirectPhysicalContext::DeploymentR2 {
                deployment_id: "deployment".into(),
                bucket_namespace: "bucket".into(),
            },
            write_credential: fixture_credential("write"),
            read_credential: fixture_credential("read"),
            presign_credential: fixture_credential("presign"),
        }],
    };
    admission.logical_fingerprint = admission.fingerprint("deployment").unwrap();
    db.admit_direct_upload(
        "deployment",
        &admission,
        &registry.scope_key,
        &DirectSqlOwner::Oci,
        25,
    )
    .await
    .unwrap();

    // Active direct upload blocks registry deletion readiness.
    let now = crate::db::unix_now();
    let readiness = db
        .registry_deletion_readiness(registry_id, now)
        .await
        .unwrap()
        .unwrap();
    assert!(readiness.blockers.active_sessions >= 1);

    // Active direct upload also blocks org hard purge.
    assert!(db.soft_delete_org(org_id, 0).await.unwrap());
    assert!(db.hard_purge_org(org_id, now + 10).await.is_err());

    // Reap the expired session -> transitions direct upload to aborted and
    // releases OCI upload session + quota.
    let expired = db
        .list_expired_direct_upload_sessions(100, 0, "", 16)
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert!(
        db.reap_expired_direct_upload_session(&expired[0], 100, 200)
            .await
            .unwrap()
    );

    // Delete the empty OCI repository via planned admin mutation -> verifies
    // direct_oci_allocations(repository_id) ON DELETE RESTRICT is unblocked too!
    let repo_name = RepositoryName::parse("ns/app").unwrap();
    let repo = db
        .oci_repository(registry_id, &repo_name)
        .await
        .unwrap()
        .unwrap();
    let plan = db
        .plan_oci_repository_mutation(&PlanOciRepositoryMutation {
            registry_id,
            repository: repo_name,
            operation: OciRepositoryMutationOperation::Delete,
            description: None,
            expected_resource_version: Some(repo.resource_version),
            actor_id: "operator".into(),
            idempotency_key: "repo-del-plan".into(),
            now,
        })
        .await
        .unwrap();
    db.apply_oci_admin_mutation(&ApplyOciAdminMutation {
        mutation_id: plan.id,
        actor_id: "operator".into(),
        idempotency_key: "repo-del-apply".into(),
        confirmation_hash: plan.confirmation_hash,
        now,
    })
    .await
    .unwrap();

    // Remove the write authority and placement from the registry so we can
    // commit registry deletion cleanly without needing a mock inventory scan.
    assert!(
        db.remove_surface_write_authority(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            authority.observed_generation.unwrap(),
        )
        .await
        .unwrap()
    );
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    assert!(
        !db.delete_registry_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );
    db.fixture_backend()
        .execute(
            "UPDATE surface_placements SET desired_state = 'draining' WHERE id = ?1",
            &[crate::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    assert!(
        db.delete_registry_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );

    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    db.prepare_registry_deletion(&PrepareRegistryDeletion {
        registry_id,
        expected_version: registry.resource_version,
        operation_id: &"c".repeat(64),
        actor_id: "operator",
        now,
    })
    .await
    .unwrap();
    let readiness = db
        .registry_deletion_readiness(registry_id, now)
        .await
        .unwrap()
        .unwrap();
    assert!(readiness.is_deletable(), "{readiness:?}");

    let outcome = db
        .commit_registry_deletion(&RegistryDeletionCommit {
            registry_id,
            expected_version: registry.resource_version,
            change_id: "del-reg-change",
            actor_kind: "user",
            actor_id: Some(user_id),
            actor_label: "operator",
            operation: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome, RegistryDeletionOutcome::Deleted);
    assert!(db.registry_by_id(registry_id).await.unwrap().is_none());

    // Finally, hard-purging the org succeeds cleanly as well.
    assert!(db.hard_purge_org(org_id, now + 10).await.unwrap());
    assert!(db.org_by_id(org_id).await.unwrap().is_none());
}

#[tokio::test]
async fn post_permit_commit_and_abort_succeed_after_binding_and_placement_bump_and_expiry() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let stage_proof = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &stage_proof,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    let staged = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &staged.admission.placements[0];
    let complete_intent = staged.complete_intent.as_ref().unwrap();
    let completion = DirectCompletionEvidence {
        session_id: staged.admission.session_id.clone(),
        logical_fingerprint: staged.admission.logical_fingerprint.clone(),
        operation_id: complete_intent.operation_id.clone(),
        part_count: 1,
        sha256: stage_proof.sha256.clone(),
        byte_size: stage_proof.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: WireInteger::new(1),
            placement_resource_version: WireInteger::new(1),
            write_spec_version: WireInteger::new(1),
            binding_id: WireInteger::new(1),
            binding_resource_version: WireInteger::new(1),
            binding_write_revision: WireInteger::new(1),
            manifest: complete_intent.manifests[0].clone(),
            promotion_operation_id: direct_destination_promotion_operation_id(
                &complete_intent.session,
                WireInteger::new(1),
                &complete_intent.operation_id,
            )
            .unwrap(),
            staging_incarnation: stage_proof.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "final-version".into(),
            },
            final_etag: "\"final-etag\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: "deployment".into(),
            session: complete_intent.session.clone(),
            admission_expires_at: staged.admission.expires_at,
            complete_operation_id: complete_intent.operation_id.clone(),
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            placement: placement.public_ref("deployment").unwrap(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: completion.placements[0].promotion_operation_id.clone(),
            reservation_nonce: "6".repeat(64),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete_intent.session.clone(),
            operation_id: complete_intent.operation_id.clone(),
            expected_resource_version: complete_intent.expected_resource_version,
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            manifest: complete_intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: completion.sha256.clone(),
        byte_size: completion.byte_size,
        source_incarnation: completion.placements[0].staging_incarnation.clone(),
        final_incarnation: completion.placements[0].final_incarnation.clone(),
        final_etag: completion.placements[0].final_etag.clone(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(12),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activate = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&admitted.admission.intent.expected_sha256),
        13,
    )
    .unwrap();
    db.retain_direct_baselines("deployment", &staged, &[baseline], Vec::new(), activate, 13)
        .await
        .unwrap();
    let baselined = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();

    // Bump both placement and binding resource versions AND advance clock past
    // `expires_at` after promotion permission was already latched.
    db.backend
        .execute(
            "UPDATE surface_placements SET resource_version = resource_version + 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE bindings SET resource_version = resource_version + 1",
            &[],
        )
        .await
        .unwrap();
    let past_expiry = i64::try_from(admitted.admission.expires_at.get()).unwrap() + 500;
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    let target = Database::complete_direct_cache_write_ticket_statements(
        &baselined,
        &completion,
        "deployment",
        ticket.resource_version,
        past_expiry,
    )
    .unwrap();

    // UP-3: post-permit commit MUST succeed instead of stranding promoted bytes.
    db.commit_direct_upload(
        "deployment",
        &baselined,
        &completion,
        &[guard],
        target,
        past_expiry,
    )
    .await
    .unwrap();
    let committed = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(committed.state, DirectSessionState::Committed);

    // Also verify abort retention + settlement succeed after binding/placement bump and expiry.
    let db_abort = Database::open_in_memory().await.unwrap();
    let abort_admitted = original(&db_abort).await;
    db_abort
        .backend
        .execute(
            "UPDATE surface_placements SET resource_version = resource_version + 1",
            &[],
        )
        .await
        .unwrap();
    db_abort
        .backend
        .execute(
            "UPDATE bindings SET resource_version = resource_version + 1",
            &[],
        )
        .await
        .unwrap();
    let abort_past_expiry = i64::try_from(abort_admitted.admission.expires_at.get()).unwrap() + 500;
    let abort_req = DirectAbortRequest {
        session: DirectSessionRef {
            session_id: abort_admitted.admission.session_id.clone(),
            logical_fingerprint: abort_admitted.admission.logical_fingerprint.clone(),
        },
        operation_id: "b".repeat(64),
        expected_resource_version: abort_admitted.resource_version,
    };
    db_abort
        .retain_direct_abort("deployment", &abort_req, abort_past_expiry)
        .await
        .unwrap();
    let aborting = db_abort
        .direct_upload_session("deployment", &abort_admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let evidence = DirectAbortEvidence {
        session: abort_req.session.clone(),
        operation_id: abort_req.operation_id.clone(),
        outcome: DirectAbortOutcome::Aborted,
        receipt_digest: Some("c".repeat(64)),
    };
    let abort_ticket = db_abort
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    let abort_target = Database::abort_cache_write_ticket_statements(
        "cache-single-pre",
        abort_ticket.resource_version,
        "aborted",
        abort_past_expiry,
    )
    .unwrap();
    db_abort
        .report_direct_abort_checked(
            "deployment",
            &aborting,
            &evidence,
            abort_target,
            abort_past_expiry,
        )
        .await
        .unwrap();
    let aborted = db_abort
        .direct_upload_session("deployment", &abort_admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(aborted.state, DirectSessionState::Aborted);
}

#[tokio::test]
async fn rollback_unpromoted_direct_upload_clears_baselines_and_restores_abortability() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let intent = complete(&admitted);
    let retained = db
        .retain_direct_complete("deployment", &admitted.admission.session_id, &intent, 11)
        .await
        .unwrap();
    let stage_proof = stage(&retained, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &retained,
        &stage_proof,
        DirectDependencyPhase::Content,
        12,
    )
    .await
    .unwrap();
    let staged = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let placement = &staged.admission.placements[0];
    let complete_intent = staged.complete_intent.as_ref().unwrap();
    let reservation = DirectDestinationBaselineBinding {
        deployment_id: "deployment".into(),
        session: complete_intent.session.clone(),
        admission_expires_at: staged.admission.expires_at,
        complete_operation_id: complete_intent.operation_id.clone(),
        complete_intent_digest: complete_intent.fingerprint().unwrap(),
        placement: placement.public_ref("deployment").unwrap(),
        protected_profile_digest: placement.protected_profile_digest.clone(),
        final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
        scope: DirectDestinationReservationScope::Managed {
            bucket_namespace: "bucket".into(),
        },
        reservation_operation_id: direct_destination_promotion_operation_id(
            &complete_intent.session,
            WireInteger::new(1),
            &complete_intent.operation_id,
        )
        .unwrap(),
        reservation_nonce: "6".repeat(64),
        reservation_revision: WireInteger::new(1),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: reservation,
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(12),
        expires_at: WireInteger::new(30),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activate = Database::activate_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&admitted.admission.intent.expected_sha256),
        13,
    )
    .unwrap();
    db.retain_direct_baselines("deployment", &staged, &[baseline], Vec::new(), activate, 13)
        .await
        .unwrap();
    let latched = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!latched.baselines.is_empty());

    // While latched, direct abort MUST be refused.
    let abort_req = DirectAbortRequest {
        session: complete_intent.session.clone(),
        operation_id: "4".repeat(64),
        expected_resource_version: latched.resource_version,
    };
    assert!(
        db.retain_direct_abort("deployment", &abort_req, 35)
            .await
            .is_err()
    );

    // Invalid evidence digest and stale resource_version MUST be refused.
    assert!(
        db.rollback_unpromoted_direct_upload_session(
            "deployment",
            &latched,
            latched.resource_version,
            "not-a-digest",
            36,
        )
        .await
        .is_err()
    );
    assert!(
        db.rollback_unpromoted_direct_upload_session(
            "deployment",
            &latched,
            WireInteger::new(latched.resource_version.get() - 1),
            &"5".repeat(64),
            36,
        )
        .await
        .is_err()
    );

    // Valid rollback clears baselines and increments resource_version.
    let rolled_back = db
        .rollback_unpromoted_direct_upload_session(
            "deployment",
            &latched,
            latched.resource_version,
            &"5".repeat(64),
            36,
        )
        .await
        .unwrap();
    assert_eq!(rolled_back.state, DirectSessionState::StagedVerified);
    assert!(rolled_back.baselines.is_empty());
    assert_eq!(
        rolled_back.resource_version.get(),
        latched.resource_version.get() + 1
    );

    // After rollback, retaining an abort at the new resource_version succeeds.
    let abort_after = DirectAbortRequest {
        session: complete_intent.session.clone(),
        operation_id: "6".repeat(64),
        expected_resource_version: rolled_back.resource_version,
    };
    let aborting = db
        .retain_direct_abort("deployment", &abort_after, 40)
        .await
        .unwrap();
    assert_eq!(aborting.state, DirectSessionState::Aborting);
}

#[tokio::test]
async fn frozen_session_settles_within_grace_window_while_unclosed_and_past_grace_expire() {
    let db = Database::open_in_memory().await.unwrap();
    let admitted = original(&db).await;
    let upload_expiry = i64::try_from(admitted.admission.expires_at.get()).unwrap();
    let settlement_deadline = direct_upload_settlement_deadline_i64(upload_expiry);
    let intent = complete(&admitted);

    // Freeze validly before `admission.expires_at`.
    let retained = db
        .retain_direct_complete(
            "deployment",
            &admitted.admission.session_id,
            &intent,
            upload_expiry - 5,
        )
        .await
        .unwrap();
    assert!(retained.complete_intent.is_some());

    // Advance clock past `admission.expires_at` (inside settlement grace window).
    let in_grace = upload_expiry + 60;
    assert!(in_grace < settlement_deadline);

    // Replay Freeze, retain verified stage, activate cache ticket & retain
    // baselines, and commit all succeed within the settlement grace window.
    let replayed = db
        .retain_direct_complete(
            "deployment",
            &admitted.admission.session_id,
            &intent,
            in_grace,
        )
        .await
        .unwrap();
    assert_eq!(replayed.complete_intent.as_ref(), Some(&intent));

    let stage_proof = stage(&replayed, &intent);
    db.retain_direct_verified_stage(
        "deployment",
        &replayed,
        &stage_proof,
        DirectDependencyPhase::Content,
        in_grace + 1,
    )
    .await
    .unwrap();
    let staged = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(staged.state, DirectSessionState::StagedVerified);

    let placement = &staged.admission.placements[0];
    let complete_intent = staged.complete_intent.as_ref().unwrap();
    let completion = DirectCompletionEvidence {
        session_id: staged.admission.session_id.clone(),
        logical_fingerprint: staged.admission.logical_fingerprint.clone(),
        operation_id: complete_intent.operation_id.clone(),
        part_count: 1,
        sha256: staged.admission.intent.expected_sha256.clone(),
        byte_size: staged.admission.intent.byte_size,
        projection: None,
        placements: vec![DirectPlacementEvidence {
            placement_id: placement.placement_id,
            placement_resource_version: placement.placement_resource_version,
            write_spec_version: placement.write_spec_version,
            binding_id: placement.binding_id,
            binding_resource_version: placement.binding_resource_version,
            binding_write_revision: placement.binding_write_revision,
            manifest: complete_intent.manifests[0].clone(),
            promotion_operation_id: direct_destination_promotion_operation_id(
                &complete_intent.session,
                placement.placement_id,
                &complete_intent.operation_id,
            )
            .unwrap(),
            staging_incarnation: stage_proof.placements[0].staging_incarnation.clone(),
            final_incarnation: DirectObjectIncarnation::ProviderVersion {
                version: "v-final".into(),
            },
            final_etag: "\"final-grace\"".into(),
        }],
    };
    let guard = DirectFinalGuardRecord {
        version: 1,
        reservation: DirectDestinationBaselineBinding {
            deployment_id: "deployment".into(),
            session: complete_intent.session.clone(),
            admission_expires_at: staged.admission.expires_at,
            complete_operation_id: complete_intent.operation_id.clone(),
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            placement: placement.public_ref("deployment").unwrap(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
            final_key_digest: direct_destination_key_digest(&placement.final_key).unwrap(),
            scope: DirectDestinationReservationScope::Managed {
                bucket_namespace: "bucket".into(),
            },
            reservation_operation_id: completion.placements[0].promotion_operation_id.clone(),
            reservation_nonce: "6".repeat(64),
            reservation_revision: WireInteger::new(1),
        },
        selected: DirectSelectedCompleteCommitment {
            version: 1,
            session: complete_intent.session.clone(),
            operation_id: complete_intent.operation_id.clone(),
            expected_resource_version: complete_intent.expected_resource_version,
            complete_intent_digest: complete_intent.fingerprint().unwrap(),
            manifest: complete_intent.manifests[0].clone(),
            protected_profile_digest: placement.protected_profile_digest.clone(),
        },
        sha256: completion.sha256.clone(),
        byte_size: completion.byte_size,
        source_incarnation: completion.placements[0].staging_incarnation.clone(),
        final_incarnation: completion.placements[0].final_incarnation.clone(),
        final_etag: completion.placements[0].final_etag.clone(),
    };
    let baseline = DirectDestinationBaselineEvidence {
        binding: guard.reservation.clone(),
        observation_operation_id: "a".repeat(64),
        issued_at: WireInteger::new(u64::try_from(in_grace + 1).unwrap()),
        expires_at: WireInteger::new(u64::try_from(in_grace + 20).unwrap()),
        state: DirectDestinationBaselineState::Missing {},
    };
    let activate = Database::activate_direct_cache_write_ticket_statements(
        "cache-single-pre",
        1,
        None,
        0,
        0,
        None,
        Some(&admitted.admission.intent.expected_sha256),
        in_grace + 2,
    )
    .unwrap();
    db.retain_direct_baselines(
        "deployment",
        &staged,
        &[baseline],
        Vec::new(),
        activate,
        in_grace + 2,
    )
    .await
    .unwrap();
    let baselined = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    let ticket = db
        .cache_write_ticket("cache-single-pre")
        .await
        .unwrap()
        .unwrap();
    let target = Database::complete_direct_cache_write_ticket_statements(
        &baselined,
        &completion,
        "deployment",
        ticket.resource_version,
        in_grace + 3,
    )
    .unwrap();
    db.commit_direct_upload(
        "deployment",
        &baselined,
        &completion,
        &[guard],
        target,
        in_grace + 3,
    )
    .await
    .unwrap();
    let committed = db
        .direct_upload_session("deployment", &admitted.admission.session_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(committed.state, DirectSessionState::Committed);

    // An unclosed session past `admission.expires_at` is still refused on initial Freeze.
    let db_unclosed = Database::open_in_memory().await.unwrap();
    let unclosed = original(&db_unclosed).await;
    let unclosed_intent = complete(&unclosed);
    assert!(
        db_unclosed
            .retain_direct_complete(
                "deployment",
                &unclosed.admission.session_id,
                &unclosed_intent,
                upload_expiry,
            )
            .await
            .is_err()
    );

    // A frozen session past `settlement_deadline` is refused on stage verification.
    let db_past = Database::open_in_memory().await.unwrap();
    let past = original(&db_past).await;
    let past_intent = complete(&past);
    let frozen_past = db_past
        .retain_direct_complete(
            "deployment",
            &past.admission.session_id,
            &past_intent,
            upload_expiry - 5,
        )
        .await
        .unwrap();
    let past_stage = stage(&frozen_past, &past_intent);
    assert!(
        db_past
            .retain_direct_verified_stage(
                "deployment",
                &frozen_past,
                &past_stage,
                DirectDependencyPhase::Content,
                settlement_deadline,
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn native_direct_upload_cache_ticket_excluded_from_cache_scan_and_settles_in_grace() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();

    let session_id = "native-grace-cache-session";
    let sha = "c".repeat(64);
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
            "nar/native-grace.nar",
            1024,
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
    let native_record = crate::db::NativeDirectUploadRecord {
        deployment_id: "deployment".into(),
        session_id: session_id.into(),
        principal_id: "principal-1".into(),
        client_operation_id: "2".repeat(64),
        oci_upload_id: None,
        source_sha256: sha.clone(),
        declared_size: 1024,
        state: "completing".into(),
        verified_sha256: Some(sha.clone()),
        verified_size: Some(1024),
        materialization_placement_id: None,
        materialization_binding_id: None,
        state_json: format!(
            r#"{{"original":{{"expires_at":{upload_expiry},"owner":{{"Cache":{{"cache_id":1,"ticket_id":"{session_id}"}}}}}},"complete":{{"operation_id":"{}"}}}}"#,
            "3".repeat(64)
        ),
        resource_version: 1,
    };
    db.create_native_direct_upload(&native_record)
        .await
        .unwrap();

    // Past `upload_expiry`, `cache_scan` queries MUST exclude the non-terminal
    // `native_direct_uploads` ticket and refuse recovery/uncertainty mutations.
    assert!(
        db.list_expired_cache_write_tickets(1, in_grace, 0, "", 16)
            .await
            .unwrap()
            .iter()
            .all(|item| item.ticket_id != session_id)
    );
    assert!(
        db.list_expired_cache_write_tickets_global(in_grace, 0, "", 16)
            .await
            .unwrap()
            .iter()
            .all(|item| item.ticket_id != session_id)
    );

    let active = db
        .activate_direct_cache_write_ticket(
            session_id,
            ticket.resource_version,
            Some(1),
            1024,
            1,
            None,
            Some(&sha),
            in_grace,
        )
        .await
        .unwrap();
    assert_eq!(active.state, "active");

    assert!(
        db.recover_expired_cache_write_ticket(session_id, active.resource_version, in_grace + 1)
            .await
            .is_err()
    );
    assert!(
        db.mark_cache_write_ticket_uncertain(session_id, active.resource_version, in_grace + 1)
            .await
            .is_err()
    );

    // Mismatched verified identity fails closed and rolls back atomically.
    let mut committed = native_record.clone();
    committed.state = "committed".into();
    committed.resource_version = 2;
    let wrong_hash = Database::complete_native_direct_cache_write_ticket_statements(
        "deployment",
        session_id,
        &"d".repeat(64),
        1024,
        active.resource_version,
        in_grace + 5,
    )
    .unwrap();
    assert!(
        db.replace_native_direct_upload(&committed, 1, wrong_hash)
            .await
            .is_err()
    );
    assert_eq!(
        db.cache_write_ticket(session_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );

    // Exact verified identity settles the cache ticket past `upload_expiry`
    // atomically with the journal commit.
    let settle = Database::complete_native_direct_cache_write_ticket_statements(
        "deployment",
        session_id,
        &sha,
        1024,
        active.resource_version,
        in_grace + 5,
    )
    .unwrap();
    db.replace_native_direct_upload(&committed, 1, settle)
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
