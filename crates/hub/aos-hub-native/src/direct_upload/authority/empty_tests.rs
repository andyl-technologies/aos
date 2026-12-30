//! External binding placement credential-drift and revocation checks.

use super::*;

#[tokio::test]
async fn external_placement_checks_current_credentials_and_rejects_drift_or_revocation() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org_id = db.create_org("external-empty", "External").await.unwrap();
    let owner = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "external-binding",
            &owner.stable_id,
            "External",
            "s3",
            None,
            Some("qualified-bucket"),
            Some("managed/binding"),
            Some("https"),
            Some("dns"),
            Some(b"s3.fleet.test"),
            Some(443),
            Some("test-region"),
            Some("private"),
        )
        .await
        .unwrap();
    for purpose in ["read", "write", "presign"] {
        let credential = db
            .set_binding_credential_revision(
                binding_id,
                purpose,
                &format!("secret://fixture/{purpose}/v1"),
                0,
                &"4".repeat(64),
                "system:test",
            )
            .await
            .unwrap();
        db.validate_binding_credential_revision(
            binding_id,
            purpose,
            credential.generation,
            "valid",
            None,
            credential.head_resource_version,
        )
        .await
        .unwrap();
    }
    let revision = db
        .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "revision-1".into(),
            capability_fingerprint: "capability-1".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, revision.revision, "valid", None, None)
        .await
        .unwrap();
    let state = db.binding_write_state(binding_id).await.unwrap().unwrap();
    db.set_current_binding_write_revision(binding_id, revision.revision, state.resource_version)
        .await
        .unwrap();
    let cache = db
        .create_binary_cache(
            Some(org_id),
            "external-empty",
            "External",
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
            binding_id,
            prefix: "managed/binding/cache".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: true,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, revision.revision)
        .await
        .unwrap();
    db.create_surface_write_authority(
        SurfaceTarget::BinaryCache(cache),
        "external-writer",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision.revision,
    )
    .await
    .unwrap();

    let binding = db.binding(binding_id).await.unwrap().unwrap();
    let protected_profiles = vec![acceptance::tests::external_profile_fixture(&binding)];
    let (trust, _) = acceptance::tests::managed_declarative_fixture();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let authority = Arc::new(NativeDirectUploadAuthority {
        db: db.clone(),
        rpc: rpc(db.clone(), http.clone()).await,
        worker_origin: "https://localhost:8443".into(),
        executor_origin: "https://localhost:8443".into(),
        deployment: "deployment-1".into(),
        storage_key: StorageWorkKey::new(&[21; 32]).unwrap(),
        guard_key: StorageWorkKey::new(&[22; 32]).unwrap(),
        trust: Arc::new(trust),
        http,
        clock_uncertainty_seconds: 2,
        discovery: Arc::new(tokio::sync::OnceCell::new()),
        publication_preparations: None,
        lookup_slots: Arc::new(tokio::sync::Semaphore::new(8)),
    });
    let cache = db.binary_cache_by_id(cache).await.unwrap().unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: "ed".repeat(32),
        target: DirectUploadTarget::CacheObject {
            cache_id: cache.stable_id,
            path: "nar/empty.nar".into(),
        },
        expected_sha256: hex::encode(sha2::Sha256::digest([])),
        byte_size: WireInteger::new(0),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };

    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    authority
        .resolve_placement(&placement, "nar/empty.nar", &intent, &protected_profiles)
        .await
        .unwrap();

    // Every purpose must match the current SQL head, including its publication
    // pins. A complete result for the other purposes cannot hide a mismatch.
    for purpose in ["write", "read", "presign"] {
        for (field, expected) in [
            ("generation", "direct purpose credential generation changed"),
            ("secret", "direct purpose credential publication changed"),
            (
                "fingerprint",
                "direct purpose credential publication changed",
            ),
            ("purpose", "direct current purpose credential absent"),
        ] {
            let mut changed = protected_profiles.clone();
            let DirectProtectedProfile::External { profile, .. } = &mut changed[0] else {
                unreachable!();
            };
            let credential = match purpose {
                "write" => &mut profile.selector.write_credential,
                "read" => &mut profile.selector.read_credential,
                "presign" => &mut profile.selector.presign_credential,
                _ => unreachable!(),
            };
            match field {
                "generation" => credential.generation = WireInteger::new(2),
                "secret" => credential.secret_version_ref.push_str("-changed"),
                "fingerprint" => credential.credential_fingerprint = "5".repeat(64),
                "purpose" => credential.purpose = "missing".into(),
                _ => unreachable!(),
            }
            let error = authority
                .resolve_placement(&placement, "nar/empty.nar", &intent, &changed)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), expected, "{purpose}/{field}");
        }
    }

    let current = db
        .current_binding_credential(binding_id, "read")
        .await
        .unwrap()
        .unwrap();
    db.validate_binding_credential_revision(
        binding_id,
        "read",
        current.generation,
        "invalid",
        Some("revoked"),
        current.head_resource_version,
    )
    .await
    .unwrap();
    let error = authority
        .resolve_placement(&placement, "nar/empty.nar", &intent, &protected_profiles)
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "direct purpose credential generation changed"
    );
}
