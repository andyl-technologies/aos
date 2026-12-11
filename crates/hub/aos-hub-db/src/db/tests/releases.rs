//! Releases regression cases and contract checks.

use super::*;

#[tokio::test]
async fn channel_floors_persist_and_overwrite() {
    let db = Database::open_in_memory().await.unwrap();
    let id = db.register_registry("demo", &[], false).await.unwrap();
    assert!(db.channel_floor(id, "stable").await.unwrap().is_none());
    db.set_channel_floor(id, "stable", "1.0.0").await.unwrap();
    db.set_channel_floor(id, "stable", "1.2.0").await.unwrap();
    assert_eq!(
        db.channel_floor(id, "stable").await.unwrap().as_deref(),
        Some("1.2.0")
    );
}

#[tokio::test]
async fn update_channels_replaces_only_channels() {
    let db = Database::open_in_memory().await.unwrap();
    let id = db.register_registry("demo", &[], false).await.unwrap();
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        name: "demo".into(),
        releases: vec![ReleaseRow {
            semver: "1.0.0".into(),
            tag_oid: "t".repeat(64),
            commit_oid: "c".repeat(64),
            signer: None,
            tagged_at: Some(1),
            pack_present: false,
        }],
        channels: vec![ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.0.0".into()),
            partitions: vec![Some("1.0.0".into()); 256],
        }],
        ..Default::default()
    };
    db.apply_snapshot(id, &snapshot).await.unwrap();

    let mut partitions = vec![Some("1.0.0".to_string()); 256];
    partitions[0] = None;
    db.update_channels(
        id,
        &[ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.0.0".into()),
            partitions,
        }],
    )
    .await
    .unwrap();

    let channels = db.list_channels(id).await.unwrap();
    assert_eq!(channels[0].partitions.iter().flatten().count(), 255);
    // Releases (and the rest of the index) are untouched.
    assert_eq!(db.list_releases(id).await.unwrap().len(), 1);
    assert_eq!(db.index_status(id).await.unwrap().unwrap().state, "fresh");
}

#[tokio::test]
async fn registry_delete_rejects_active_publication_without_partial_history() {
    let db = Database::open_in_memory().await.unwrap();
    let id = db
        .register_registry("publishing", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_id(id).await.unwrap().unwrap();
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "active-publication".into(),
        registry_id: id,
        generation: "active-generation".into(),
        manifest_digest: "c".repeat(64),
        refs_digest: "d".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();

    let change_id = uuid::Uuid::new_v4().to_string();
    let error = db
        .delete_registry_at_version(
            id,
            registry.resource_version,
            &change_id,
            "user",
            Some(7),
            "operator@example.test",
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("active publication or upload"));
    assert!(db.registry_by_id(id).await.unwrap().is_some());
    assert!(db.changeset(&change_id).await.unwrap().is_none());
}

#[tokio::test]
async fn pointer_advance_accepts_a_raced_retry_for_the_same_publication() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("pointer-race", "Pointer Race").await.unwrap();
    let binding_id = create_test_binding(&db, org_id, "primary", "/tmp/pointer-race").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "registry",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();

    let publication_id = "pointerracepublication00000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "generation-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(publication_id, "preparing", "writing_pointers", 2)
            .await
            .unwrap()
    );

    let watermark_version = placement.watermark_resource_version.unwrap();
    let advanced = db
        .begin_registry_pointer_advance(
            publication_id,
            placement.id,
            placement.resource_version,
            watermark_version,
            3,
        )
        .await
        .unwrap();
    let raced_retry = db
        .begin_registry_pointer_advance(
            publication_id,
            placement.id,
            placement.resource_version,
            watermark_version,
            4,
        )
        .await
        .unwrap();
    let current_retry = db
        .begin_registry_pointer_advance(
            publication_id,
            placement.id,
            placement.resource_version,
            advanced.watermark_resource_version.unwrap(),
            5,
        )
        .await
        .unwrap();

    assert_eq!(
        advanced.watermark_pending_publication_id.as_deref(),
        Some(publication_id)
    );
    assert_eq!(
        raced_retry.watermark_resource_version,
        advanced.watermark_resource_version
    );
    assert_eq!(
        raced_retry.watermark_pending_publication_id,
        advanced.watermark_pending_publication_id
    );
    assert_eq!(
        current_retry.watermark_resource_version,
        advanced.watermark_resource_version
    );
    assert_eq!(
        current_retry.watermark_pending_publication_id,
        advanced.watermark_pending_publication_id
    );
}

#[tokio::test]
async fn registry_index_mutation_waits_for_an_active_publication() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("publication-index-fence", &[], false)
        .await
        .unwrap();
    db.mark_index_failed(registry_id, "prior failure")
        .await
        .unwrap();

    let publication_id = "publication-index-fence-1";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "generation-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();

    assert!(
        db.registry_has_active_publication(registry_id)
            .await
            .unwrap()
    );
    // PUB-J2: an abandoned or in-flight `preparing` publication has not written
    // visible pointers, so it must NOT freeze registry indexing.
    assert!(
        !db.registry_has_writing_pointers_publication(registry_id)
            .await
            .unwrap()
    );
    db.mark_index_stale(registry_id, "preparing does not block")
        .await
        .unwrap();
    db.mark_index_failed(registry_id, "prior failure")
        .await
        .unwrap();
    let prior = db.index_status(registry_id).await.unwrap().unwrap();

    // Once the publication enters `writing_pointers`, indexing MUST wait.
    assert!(
        db.advance_registry_publication(
            publication_id,
            "preparing",
            "writing_pointers",
            unix_now()
        )
        .await
        .unwrap()
    );
    assert!(
        db.registry_has_writing_pointers_publication(registry_id)
            .await
            .unwrap()
    );
    assert!(db.mark_index_pending(registry_id).await.is_err());
    assert!(db.mark_index_stale(registry_id, "transient").await.is_err());
    assert!(
        db.mark_index_failed(registry_id, "replacement")
            .await
            .is_err()
    );
    let retained = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(retained.state, prior.state);
    assert_eq!(retained.error, prior.error);
    assert_eq!(retained.generation, prior.generation);

    db.fail_registry_publication(publication_id, unix_now())
        .await
        .unwrap();
    assert!(
        !db.registry_has_active_publication(registry_id)
            .await
            .unwrap()
    );
    db.mark_index_pending(registry_id).await.unwrap();
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "pending"
    );
}

#[tokio::test]
async fn registry_publication_manifest_is_invisible_and_exact() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("publication", &[], false)
        .await
        .unwrap();
    let publication_id = "publication000000000000000000000001";
    let publication = db
        .create_registry_publication(&NewRegistryPublication {
            publication_id: publication_id.into(),
            registry_id,
            generation: "generation-1".into(),
            manifest_digest: "a".repeat(64),
            refs_digest: "b".repeat(64),
            default_commit: Some("c".repeat(40)),
            parent_publication_id: None,
        })
        .await
        .unwrap();
    assert_eq!(publication.ordinal, 1);
    assert_eq!(publication.state, "preparing");

    let immutable = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "objects/immutable".into(),
            content_hash: Some("d".repeat(64)),
            size: Some(7),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    let pointer = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "info/refs".into(),
            content_hash: Some("e".repeat(64)),
            size: Some(9),
            object_kind: "mutable_pointer".into(),
            mutable_publication_id: Some(publication_id.into()),
        })
        .await
        .unwrap();
    let pointer_id = pointer.id;
    for (object, kind, hash, size) in [
        (immutable, "immutable", "d".repeat(64), 7),
        (pointer, "mutable_pointer", "e".repeat(64), 9),
    ] {
        db.set_registry_publication_object(&SetRegistryPublicationObject {
            publication_id: publication_id.into(),
            surface_object_id: object.id,
            object_kind: kind.into(),
            expected_hash: hash,
            expected_size: size,
        })
        .await
        .unwrap();
    }
    let objects = db
        .registry_publication_upload_objects(publication_id)
        .await
        .unwrap();
    assert_eq!(objects.len(), 2);
    assert_eq!(objects[0].object_kind, "immutable");
    assert_eq!(objects[1].object_kind, "mutable_pointer");
    assert!(objects.iter().all(|object| !object.verified));
    let selected = db
        .registry_publication_upload_object(publication_id, pointer_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(selected.surface_object_id, pointer_id);
    assert_eq!(selected.object_kind, "mutable_pointer");
    assert!(!selected.verified);
    assert!(
        db.registry_publication_upload_object(publication_id, i64::MAX)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !db.registry_publication_class_is_complete(publication_id, "immutable")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn empty_registry_publication_object_class_is_complete() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("minimal-publish", "Minimal publish")
        .await
        .unwrap();
    let binding_id =
        create_test_binding(&db, org_id, "minimal-publish", "/tmp/minimal-publish").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "private", &[], false)
        .await
        .unwrap();
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "minimal-publish",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let publication_id = "minimalpublication00000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "minimal-generation".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();

    assert!(
        db.registry_publication_class_is_complete(publication_id, "immutable")
            .await
            .unwrap()
    );
    assert!(
        db.registry_publication_class_is_complete(publication_id, "mutable_pointer")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn registry_publication_inherits_exact_reusable_evidence() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("reuse", "Reuse").await.unwrap();
    let binding_id = create_test_binding(&db, org_id, "reuse", "/tmp/reuse").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let mut placement =
        topology_placement(SurfaceTarget::Registry(registry_id), "primary", "reuse", 0);
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();

    let first_publication = "reusepublication000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: first_publication.into(),
        registry_id,
        generation: "generation-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(40)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        first_publication,
        &[RegistryPublicationManifestObject {
            object_key: "images/sha256/aa/system.qcow2".into(),
            expected_hash: "d".repeat(64),
            expected_size: 91,
            object_kind: "immutable".into(),
        }],
    )
    .await
    .unwrap();
    let object = db
        .surface_object_named(
            SurfaceTarget::Registry(registry_id),
            "images/sha256/aa/system.qcow2",
        )
        .await
        .unwrap()
        .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: first_publication.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();
    db.record_registry_publication_object_presence(
        first_publication,
        object.id,
        placement.id,
        &"d".repeat(64),
        91,
        Some("\"r2-version-1\""),
        2,
    )
    .await
    .unwrap();
    db.fail_registry_publication(first_publication, 3)
        .await
        .unwrap();

    let second_publication = "reusepublication000000000000000002";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: second_publication.into(),
        registry_id,
        generation: "generation-2".into(),
        manifest_digest: "e".repeat(64),
        refs_digest: "f".repeat(64),
        default_commit: Some("0".repeat(40)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_object(&SetRegistryPublicationObject {
        publication_id: second_publication.into(),
        surface_object_id: object.id,
        object_kind: "immutable".into(),
        expected_hash: "d".repeat(64),
        expected_size: 91,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: second_publication.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 4,
    })
    .await
    .unwrap();

    db.inherit_registry_publication_object_evidence(second_publication, 5)
        .await
        .unwrap();

    let evidence = db
        .backend
        .query_opt(
            "SELECT observed_hash, observed_size, strong_etag, observed_at
                 FROM registry_publication_object_evidence
                 WHERE publication_id = ?1 AND surface_object_id = ?2
                   AND placement_id = ?3",
            &vals![second_publication, object.id, placement.id],
        )
        .await
        .unwrap()
        .unwrap();
    let usage = db.org_usage(org_id).await.unwrap();
    assert_eq!((usage.used_bytes, usage.object_count), (91, 1));

    assert_eq!(evidence.get::<String>(0).unwrap(), "d".repeat(64));
    assert_eq!(evidence.get::<i64>(1).unwrap(), 91);
    assert_eq!(evidence.get::<String>(2).unwrap(), "\"r2-version-1\"");
    assert_eq!(evidence.get::<i64>(3).unwrap(), 5);
}

#[tokio::test]
async fn publication_presence_requires_exact_hybrid_placement_fence() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("fenced-upload", "Fenced upload")
        .await
        .unwrap();
    let binding_id = create_test_binding(&db, org_id, "fenced-upload", "/tmp/fenced-upload").await;
    let binding = db.binding(binding_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "fenced-upload",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let publication_id = "fenced-upload-publication";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "generation-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(40)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let digest = "d".repeat(64);
    db.admit_registry_publication_manifest_objects(
        registry_id,
        publication_id,
        &[RegistryPublicationManifestObject {
            object_key: "images/sha256/dd/system.qcow2".into(),
            expected_hash: digest.clone(),
            expected_size: 91,
            object_kind: "immutable".into(),
        }],
    )
    .await
    .unwrap();
    let object = db
        .surface_object_named(
            SurfaceTarget::Registry(registry_id),
            "images/sha256/dd/system.qcow2",
        )
        .await
        .unwrap()
        .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();

    let record = |placement_version, binding_version| {
        db.record_registry_publication_object_presence_fenced(
            publication_id,
            object.id,
            placement.id,
            &digest,
            91,
            Some("\"r2-version-1\""),
            2,
            placement_version,
            binding_version,
        )
    };
    assert!(
        record(placement.resource_version + 1, binding.resource_version)
            .await
            .is_err()
    );
    assert!(
        !db.registry_publication_class_is_complete(publication_id, "immutable")
            .await
            .unwrap()
    );
    record(placement.resource_version, binding.resource_version)
        .await
        .unwrap();
    assert_eq!(
        db.surface_object_usage(object.id)
            .await
            .unwrap()
            .unwrap()
            .accounted_bytes,
        91
    );

    assert!(
        record(placement.resource_version, binding.resource_version + 1)
            .await
            .is_err()
    );
    assert!(
        db.registry_publication_class_is_complete(publication_id, "immutable")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn confirm_surface_write_authority_blocks_while_registry_publication_active() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("authority-pub-fence", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let mut placement_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "authority-pub-fence",
        1,
    );
    placement_spec.binding_id = binding.id;
    let placement = db.create_surface_placement(&placement_spec).await.unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    let write_generation =
        create_valid_write_credential(&db, binding.id, "secret://authority-fence/write/v1").await;
    let write_rev = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: write_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "auth-pub-fence-rev-1".into(),
            capability_fingerprint: "auth-pub-fence-cap".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, write_rev.revision, "valid", None, None)
        .await
        .unwrap();
    let write_state = db.binding_write_state(binding.id).await.unwrap().unwrap();
    let write_state = db
        .set_current_binding_write_revision(
            binding.id,
            write_rev.revision,
            write_state.resource_version,
        )
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, write_rev.revision)
        .await
        .unwrap();
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "authority-pub-fence-v1",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            write_rev.revision,
        )
        .await
        .unwrap();

    // Rotate to a second valid write revision so we have a pending promotion to confirm.
    let rotated_generation =
        create_valid_write_credential(&db, binding.id, "secret://authority-fence/write/v2").await;
    let rotated_rev = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: rotated_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "auth-pub-fence-rev-2".into(),
            capability_fingerprint: "auth-pub-fence-cap".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rotated_rev.revision, "valid", None, None)
        .await
        .unwrap();
    db.set_current_binding_write_revision(
        binding.id,
        rotated_rev.revision,
        write_state.resource_version,
    )
    .await
    .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rotated_rev.revision)
        .await
        .unwrap();
    let pending = db
        .request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            placement.id,
            placement.id,
            placement.write_spec_version,
            rotated_rev.revision,
        )
        .await
        .unwrap();
    assert_eq!(pending.reconciliation_state, "pending");

    // PUB-A2 / PUB-J1: While a write-authority promotion is in flight
    // (`pending` or `failed`), creating a new registry publication must fail
    // closed so publication creation cannot race with writer promotion.
    let blocked_pub_input = NewRegistryPublication {
        publication_id: "auth-fence-blocked-during-pending".into(),
        registry_id,
        generation: "gen-auth-fence-blocked".into(),
        manifest_digest: "c".repeat(64),
        refs_digest: "d".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    };
    assert!(
        db.create_registry_publication(&blocked_pub_input)
            .await
            .is_err(),
        "publication creation must fail while write-authority promotion is pending"
    );

    // Confirm the promotion so the authority returns to `ready`, then verify
    // that an active publication blocks request, confirm, and remove.
    let ready_authority = db
        .confirm_surface_write_authority(
            pending.id,
            pending.resource_version,
            pending.desired_generation,
        )
        .await
        .unwrap();
    assert_eq!(ready_authority.reconciliation_state, "ready");

    let publication_id = "auth-fence-pub-001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "gen-auth-fence-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();

    // PUB-A2 / PUB-J1: Requesting promotion or removing write authority while
    // a publication is `preparing` must fail closed.
    assert!(
        db.request_surface_write_promotion(
            ready_authority.id,
            &ready_authority.incarnation_id,
            ready_authority.resource_version,
            placement.id,
            placement.id,
            placement.write_spec_version,
            write_rev.revision,
        )
        .await
        .is_err(),
        "request_surface_write_promotion must fail while a publication is preparing"
    );
    assert!(
        !db.remove_surface_write_authority(
            ready_authority.id,
            &ready_authority.incarnation_id,
            ready_authority.resource_version,
            ready_authority.observed_generation.unwrap(),
        )
        .await
        .unwrap(),
        "remove_surface_write_authority must refuse while a publication is preparing"
    );

    // Same guards must hold in `writing_pointers`.
    assert!(
        db.advance_registry_publication(publication_id, "preparing", "writing_pointers", 11)
            .await
            .unwrap()
    );
    assert!(
        db.request_surface_write_promotion(
            ready_authority.id,
            &ready_authority.incarnation_id,
            ready_authority.resource_version,
            placement.id,
            placement.id,
            placement.write_spec_version,
            write_rev.revision,
        )
        .await
        .is_err(),
        "request_surface_write_promotion must fail while a publication is writing_pointers"
    );
    assert!(
        !db.remove_surface_write_authority(
            ready_authority.id,
            &ready_authority.incarnation_id,
            ready_authority.resource_version,
            ready_authority.observed_generation.unwrap(),
        )
        .await
        .unwrap(),
        "remove_surface_write_authority must refuse while a publication is writing_pointers"
    );

    // Defense-in-depth: even if a pending authority row already existed while
    // a publication was active, `confirm_surface_write_authority` also fails
    // closed until the publication reaches a terminal state.
    db.backend
        .execute(
            "UPDATE surface_write_authorities
                SET desired_binding_write_revision = ?2,
                    desired_generation = desired_generation + 1,
                    reconciliation_state = 'pending',
                    resource_version = resource_version + 1
              WHERE id = ?1",
            &vals![ready_authority.id, write_rev.revision],
        )
        .await
        .unwrap();
    let synthetic_pending = db
        .surface_write_authority_by_id(ready_authority.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        db.confirm_surface_write_authority(
            synthetic_pending.id,
            synthetic_pending.resource_version,
            synthetic_pending.desired_generation,
        )
        .await
        .is_err()
    );

    // Once the publication is terminal (`failed`), authority confirmation succeeds,
    // and while failed authority exists, retrying the failed publication is also
    // blocked until authority settles.
    db.fail_registry_publication(publication_id, 12)
        .await
        .unwrap();
    assert!(
        db.retry_failed_registry_publication(publication_id, 13)
            .await
            .is_err(),
        "retrying a failed publication must fail while write-authority promotion is pending"
    );
    let confirmed = db
        .confirm_surface_write_authority(
            synthetic_pending.id,
            synthetic_pending.resource_version,
            synthetic_pending.desired_generation,
        )
        .await
        .unwrap();
    assert_eq!(confirmed.reconciliation_state, "ready");
    assert_eq!(confirmed.observed_placement_id, Some(placement.id));
    assert!(
        db.remove_surface_write_authority(
            confirmed.id,
            &confirmed.incarnation_id,
            confirmed.resource_version,
            confirmed.observed_generation.unwrap(),
        )
        .await
        .unwrap(),
        "remove_surface_write_authority must succeed once no publication is active"
    );
}
