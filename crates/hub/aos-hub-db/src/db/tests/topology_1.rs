//! Topology regression cases and contract checks.

use super::*;

#[test]
fn binding_read_sql_projects_only_non_sensitive_columns() {
    fn projected_columns(sql: &str) -> Vec<&str> {
        sql.split_once("FROM")
            .unwrap()
            .0
            .strip_prefix("SELECT")
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
    }
    assert_eq!(
        projected_columns(BINDING_READ_DETAIL_SQL),
        [
            "id",
            "org_id",
            "name",
            "kind",
            "is_instance_default",
            "stable_id",
            "owner_scope_key",
            "resource_version",
            "created_at",
            "updated_at",
        ],
    );
    assert_eq!(
        projected_columns(BINDING_READ_SUMMARY_SQL),
        [
            "id",
            "org_id",
            "name",
            "kind",
            "is_instance_default",
            "stable_id",
        ],
    );
    for sql in [BINDING_READ_DETAIL_SQL, BINDING_READ_SUMMARY_SQL] {
        for forbidden in [
            "local_root_path",
            "object_bucket",
            "object_prefix",
            "endpoint_scheme",
            "endpoint_host_kind",
            "endpoint_host_bytes",
            "endpoint_port",
            "signing_region",
            "access_mode",
            "secret_version_ref",
            "credential_fingerprint",
        ] {
            assert!(
                !sql.contains(forbidden),
                "read projection selected {forbidden}"
            );
        }
    }
}

#[tokio::test]
async fn instance_resources_require_explicit_organization_grants() {
    let db = Database::open_in_memory().await.unwrap();
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let org_id = db
        .create_org("explicit-grants", "Explicit grants")
        .await
        .unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;

    assert!(
        db.load_consumer_scope_grant(
            crate::db::GrantResource::NetworkPolicy {
                id: "instance:public"
            },
            &scope,
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        db.list_bindings_available_to_scope(&scope)
            .await
            .unwrap()
            .is_empty()
    );
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let placement = NewSurfacePlacementSpec {
        surface: SurfaceTarget::Registry(registry_id),
        name: "primary".to_owned(),
        binding_id: binding.id,
        prefix: "explicit-grants/main".to_owned(),
        kind: "complete".to_owned(),
        desired_state: "active".to_owned(),
        hash_range: None,
        desired_read_enabled: true,
        read_order: 0,
        requires_conditional_writes: false,
    };
    assert!(db.create_surface_placement(&placement).await.is_err());

    db.grant_consumer_scope(
        crate::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &scope,
        "instance_default",
        "legacy-test",
        "request:legacy-binding-grant",
    )
    .await
    .unwrap();
    assert!(db.create_surface_placement(&placement).await.is_ok());

    let adopted = db
        .grant_consumer_scope(
            crate::db::GrantResource::Binding {
                id: binding.id,
                stable_id: &binding.stable_id,
            },
            &scope,
            "explicit",
            "test",
            "request:adopt-binding-grant",
        )
        .await
        .unwrap();
    assert_eq!(adopted.grant_generation, 1);
    assert_eq!(adopted.grant_kind, "explicit");

    let available = db.list_bindings_available_to_scope(&scope).await.unwrap();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].stable_id, binding.stable_id);
    assert_eq!(
        db.list_surface_placements(SurfaceTarget::Registry(registry_id))
            .await
            .unwrap()
            .len(),
        1
    );

    db.grant_consumer_scope(
        crate::db::GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &scope,
        "instance_default",
        "legacy-test",
        "request:legacy-network-grant",
    )
    .await
    .unwrap();
    let adopted = db
        .grant_consumer_scope(
            crate::db::GrantResource::NetworkPolicy {
                id: "instance:public",
            },
            &scope,
            "explicit",
            "test",
            "request:adopt-network-grant",
        )
        .await
        .unwrap();
    assert_eq!(adopted.grant_generation, 1);
    assert_eq!(adopted.grant_kind, "explicit");
}

#[tokio::test]
async fn unused_topology_binding_can_be_checked_and_deleted() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db
        .create_org("binding-owner", "Binding Owner")
        .await
        .unwrap();
    let binding_id = create_test_binding(&db, org, "archive", "objects").await;
    create_valid_write_credential(&db, binding_id, "native://archive/write/v1").await;

    assert!(
        db.binding_delete_blockers(binding_id)
            .await
            .unwrap()
            .is_empty()
    );
    let binding = db.binding(binding_id).await.unwrap().unwrap();
    assert!(
        db.delete_topology_binding(binding_id, &binding.stable_id, &binding.owner_scope_key, 1,)
            .await
            .unwrap()
    );
    assert!(
        !db.delete_topology_binding(binding_id, &binding.stable_id, &binding.owner_scope_key, 1,)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn binding_deletion_rejects_a_different_reviewed_identity() {
    let db = Database::open_in_memory().await.unwrap();
    let first_org = db.create_org("first-owner", "First Owner").await.unwrap();
    let second_org = db.create_org("second-owner", "Second Owner").await.unwrap();
    let first_id = create_test_binding(&db, first_org, "first", "first").await;
    let second_id = create_test_binding(&db, second_org, "second", "second").await;
    let first = db.binding(first_id).await.unwrap().unwrap();
    let second = db.binding(second_id).await.unwrap().unwrap();
    let write_generation =
        create_valid_write_credential(&db, second_id, "native://second/write/v1").await;
    let write_revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: second_id,
            write_credential_generation: write_generation,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "second-write-v1".into(),
            capability_fingerprint: "second-writes".into(),
        })
        .await
        .unwrap();

    assert!(
        !db.delete_topology_binding(
            second_id,
            &first.stable_id,
            &first.owner_scope_key,
            first.resource_version,
        )
        .await
        .unwrap()
    );

    assert!(db.binding(second_id).await.unwrap().is_some());
    assert!(
        db.current_binding_credential(second_id, "write")
            .await
            .unwrap()
            .is_some()
    );
    assert!(db.binding_write_state(second_id).await.unwrap().is_some());
    assert!(
        db.binding_write_revision(second_id, write_revision.revision)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        db.list_bindings_available_to_scope(&second.owner_scope_key)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn deleted_binding_ids_are_not_reallocated() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("id-owner", "ID Owner").await.unwrap();
    let first_id = create_test_binding(&db, org, "first-id", "first").await;
    let first = db.binding(first_id).await.unwrap().unwrap();

    assert!(
        db.delete_topology_binding(
            first.id,
            &first.stable_id,
            &first.owner_scope_key,
            first.resource_version,
        )
        .await
        .unwrap()
    );

    let replacement_id = create_test_binding(&db, org, "replacement-id", "replacement").await;
    assert!(replacement_id > first_id);
}

#[tokio::test]
async fn signed_images_require_complete_exact_placement_presence_and_remain_gc_roots() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("image-roots", "Image roots").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "system", "public", &[], false)
        .await
        .unwrap();
    let binding_id = create_test_binding(&db, org_id, "images", "/tmp/image-roots").await;
    let mut placement =
        topology_placement(SurfaceTarget::Registry(registry_id), "primary", "system", 0);
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let package = signed_image_package();
    let mut snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        public_catalog_commit: Some("c".repeat(64)),
        public_catalog_release: Some("2026.8.0".into()),
        name: "AOS system".into(),
        packages: vec![package.clone()],
        releases: vec![ReleaseRow {
            semver: "2026.8.0".into(),
            tag_oid: "a".repeat(64),
            commit_oid: "c".repeat(64),
            signer: Some("release-signer".into()),
            tagged_at: Some(1),
            pack_present: true,
        }],
        release_images: vec![signed_image_release_snapshot(
            &package,
            "2026.8.0",
            &"c".repeat(64),
            &"a".repeat(64),
        )],
        channels: vec![ChannelSummary {
            name: "stable".into(),
            frontier: Some("2026.8.0".into()),
            partitions: vec![Some("2026.8.0".into()); 256],
        }],
        ..Default::default()
    };
    let identities = snapshot
        .release_images
        .iter()
        .flat_map(|release| &release.images)
        .flat_map(|image| {
            let disk = &image.delivery;
            [
                VerifiedRegistryImageObject {
                    object_key: disk.object_key.clone(),
                    sha256: disk.sha256.clone(),
                    byte_size: i64::try_from(disk.byte_size).unwrap(),
                    strong_etag: format!("\"snapshot-sha256-{}\"", disk.sha256),
                },
                VerifiedRegistryImageObject {
                    object_key: disk.artifact_contract.document.object_key.clone(),
                    sha256: disk.artifact_contract.document.sha256.clone(),
                    byte_size: i64::try_from(disk.artifact_contract.document.byte_size).unwrap(),
                    strong_etag: format!(
                        "\"snapshot-sha256-{}\"",
                        disk.artifact_contract.document.sha256
                    ),
                },
            ]
        })
        .collect::<Vec<_>>();

    // Admit the verified manifest before indexing creates derived catalogue rows.
    let origin_publication_id = "image-origin-publication";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: origin_publication_id.into(),
        registry_id,
        generation: "image-origin-generation".into(),
        manifest_digest: "1".repeat(64),
        refs_digest: "2".repeat(64),
        default_commit: Some(snapshot.commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: origin_publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: unix_now(),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        origin_publication_id,
        &identities
            .iter()
            .map(|identity| RegistryPublicationManifestObject {
                object_key: identity.object_key.clone(),
                expected_hash: identity.sha256.clone(),
                expected_size: identity.byte_size,
                object_kind: "immutable".into(),
            })
            .collect::<Vec<_>>(),
    )
    .await
    .unwrap();

    for identity in &identities {
        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &identity.object_key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            origin_publication_id,
            object.id,
            placement.id,
            &identity.sha256,
            identity.byte_size,
            Some(&identity.strong_etag),
            unix_now(),
        )
        .await
        .unwrap();
    }
    // Closing the precursor preserves verified copies without blocking indexing.
    db.fail_registry_publication(origin_publication_id, unix_now())
        .await
        .unwrap();

    db.lease_image_snapshot(
        "in-flight-index",
        &identities[0].sha256,
        identities[0].byte_size,
        unix_now() + 60,
    )
    .await
    .unwrap();
    db.lease_image_snapshot(
        "peer-index",
        &identities[0].sha256,
        identities[0].byte_size,
        unix_now() + 60,
    )
    .await
    .unwrap();
    assert!(
        db.lease_image_snapshot(
            "conflicting-size",
            &identities[0].sha256,
            identities[0].byte_size + 1,
            unix_now() + 60,
        )
        .await
        .is_err(),
        "one digest must never acquire two byte-size identities"
    );
    assert!(
        db.collectible_image_snapshots(100)
            .await
            .unwrap()
            .is_empty(),
        "an in-flight verified response must be protected before roots commit"
    );
    assert!(
        db.apply_snapshot_with_image_presence(
            registry_id,
            &snapshot,
            placement.id,
            &identities[..1],
            unix_now(),
        )
        .await
        .is_err(),
        "incomplete presence must not commit the release or channel"
    );
    assert!(db.list_releases(registry_id).await.unwrap().is_empty());
    assert!(
        db.list_system_images(registry_id).await.unwrap().is_empty(),
        "partial disk/metadata publication must not become discoverable"
    );

    db.apply_snapshot_with_image_presence(
        registry_id,
        &snapshot,
        placement.id,
        &identities,
        unix_now(),
    )
    .await
    .unwrap();

    let publication_id = "image-evidence-publication";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "image-evidence-generation".into(),
        manifest_digest: "e".repeat(64),
        refs_digest: "f".repeat(64),
        default_commit: Some(snapshot.commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: unix_now(),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        publication_id,
        &identities
            .iter()
            .map(|identity| RegistryPublicationManifestObject {
                object_key: identity.object_key.clone(),
                expected_hash: identity.sha256.clone(),
                expected_size: identity.byte_size,
                object_kind: "immutable".into(),
            })
            .collect::<Vec<_>>(),
    )
    .await
    .unwrap();

    for identity in &identities {
        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &identity.object_key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            publication_id,
            object.id,
            placement.id,
            &identity.sha256,
            identity.byte_size,
            Some(&identity.strong_etag),
            unix_now(),
        )
        .await
        .unwrap();
    }
    db.backend
        .checked_batch(&[
            Statement::new(
                "UPDATE registry_publications
                     SET state = 'ready', completed_at = ?2
                     WHERE publication_id = ?1",
                vals![publication_id, unix_now()],
            )
            .expecting(1),
            Statement::new(
                "UPDATE registry_publication_placements
                     SET state = 'ready', observed_at = ?3
                     WHERE publication_id = ?1 AND placement_id = ?2",
                vals![publication_id, placement.id, unix_now()],
            )
            .expecting(1),
        ])
        .await
        .unwrap();
    let verified_before = db
        .registry_publication_verified_object_at_placement(
            publication_id,
            placement.id,
            &identities[0].object_key,
        )
        .await
        .unwrap();
    assert!(verified_before.is_some());

    db.apply_snapshot_with_image_presence(
        registry_id,
        &snapshot,
        placement.id,
        &identities,
        unix_now(),
    )
    .await
    .unwrap();
    let verified_after = db
        .registry_publication_verified_object_at_placement(
            publication_id,
            placement.id,
            &identities[0].object_key,
        )
        .await
        .unwrap();
    assert!(
        verified_after.is_some(),
        "derived image-presence replacement must preserve publication evidence"
    );

    assert_eq!(
        db.channel_floor(registry_id, "stable")
            .await
            .unwrap()
            .as_deref(),
        Some("2026.8.0"),
        "channel visibility and its anti-rollback floor commit together"
    );
    let events_before_rollback: i64 = db
        .backend
        .query_opt("SELECT COUNT(*) FROM topology_event_outbox", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let mut rollback = snapshot.clone();
    rollback.channels[0].frontier = Some("2026.7.0".into());
    rollback.channels[0].partitions = vec![Some("2026.7.0".into()); 256];
    assert!(
        db.apply_snapshot_with_image_presence(
            registry_id,
            &rollback,
            placement.id,
            &identities,
            unix_now(),
        )
        .await
        .is_err(),
        "a channel rollback must abort the complete snapshot transaction"
    );
    assert_eq!(
        db.list_channels(registry_id).await.unwrap()[0]
            .frontier
            .as_deref(),
        Some("2026.8.0"),
        "failed floor validation must not publish channel rows"
    );
    let events_after_rollback: i64 = db
        .backend
        .query_opt("SELECT COUNT(*) FROM topology_event_outbox", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        events_after_rollback, events_before_rollback,
        "failed floor validation must not publish index or release events"
    );
    assert!(
        db.release_image_snapshot_lease("in-flight-index")
            .await
            .unwrap(),
        "presence completion releases only its own lease"
    );
    assert!(
        db.release_image_snapshot_lease("peer-index").await.unwrap(),
        "committing one index must not delete a concurrent index lease"
    );
    let root_keys = db.list_system_image_root_keys(registry_id).await.unwrap();
    assert_eq!(
        root_keys.len(),
        4,
        "two encodings root disk and metadata bytes"
    );
    let mut replica_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "replica",
        "replica",
        10,
    );
    replica_spec.binding_id = binding_id;
    let replica = db.create_surface_placement(&replica_spec).await.unwrap();
    let replica = db
        .observe_surface_placement(replica.id, "ready", "complete", 1)
        .await
        .unwrap();
    assert!(
        db.mark_index_empty_from_placement(registry_id, replica.id)
            .await
            .is_err()
    );
    assert_eq!(
        db.index_status(registry_id).await.unwrap().unwrap().state,
        "fresh",
        "an empty replica must not clear authoritative discovery state"
    );
    db.record_registry_image_presence(registry_id, replica.id, &identities, unix_now())
        .await
        .unwrap();

    // Seed direct-upload provenance and placement-version pins on one indexed
    // image placement, then re-record identical image presence. Re-indexing
    // must preserve provenance so subsequent delta publications keep passing
    // IMMUTABLE_BARRIER, while a changed strong ETag must clear provenance
    // fail-closed.
    let target_identity = &identities[0];
    db.backend
        .execute(
            "UPDATE object_placements
                SET provider_version = 'prov-v1',
                    observed_placement_resource_version = 7,
                    observed_write_spec_version = 8,
                    observed_binding_resource_version = 9
              WHERE registry_id = ?1 AND placement_id = ?2
                AND surface_object_id IN (
                    SELECT id FROM surface_objects
                     WHERE registry_id = ?1 AND object_key = ?3
                )",
            &vals![registry_id, replica.id, target_identity.object_key],
        )
        .await
        .unwrap();
    db.record_registry_image_presence(registry_id, replica.id, &identities, unix_now() + 1)
        .await
        .unwrap();
    let preserved = db
        .backend
        .query_opt(
            "SELECT provider_version, observed_placement_resource_version,
                    observed_write_spec_version, observed_binding_resource_version
               FROM object_placements
              WHERE registry_id = ?1 AND placement_id = ?2
                AND surface_object_id IN (
                    SELECT id FROM surface_objects
                     WHERE registry_id = ?1 AND object_key = ?3
                )",
            &vals![registry_id, replica.id, target_identity.object_key],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        preserved.get::<Option<String>>(0).unwrap().as_deref(),
        Some("prov-v1")
    );
    assert_eq!(preserved.get::<Option<i64>>(1).unwrap(), Some(7));
    assert_eq!(preserved.get::<Option<i64>>(2).unwrap(), Some(8));
    assert_eq!(preserved.get::<Option<i64>>(3).unwrap(), Some(9));

    let mut changed_identities = identities.clone();
    changed_identities[0].strong_etag = "\"changed-etag-v2\"".into();
    db.record_registry_image_presence(registry_id, replica.id, &changed_identities, unix_now() + 2)
        .await
        .unwrap();
    let cleared = db
        .backend
        .query_opt(
            "SELECT provider_version, observed_placement_resource_version,
                    observed_write_spec_version, observed_binding_resource_version
               FROM object_placements
              WHERE registry_id = ?1 AND placement_id = ?2
                AND surface_object_id IN (
                    SELECT id FROM surface_objects
                     WHERE registry_id = ?1 AND object_key = ?3
                )",
            &vals![registry_id, replica.id, target_identity.object_key],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cleared.get::<Option<String>>(0).unwrap(), None);
    assert_eq!(cleared.get::<Option<i64>>(1).unwrap(), None);
    assert_eq!(cleared.get::<Option<i64>>(2).unwrap(), None);
    assert_eq!(cleared.get::<Option<i64>>(3).unwrap(), None);
    db.record_registry_image_presence(registry_id, replica.id, &identities, unix_now() + 3)
        .await
        .unwrap();
    let mut mismatched = identities.clone();
    mismatched[0].sha256 = "f".repeat(64);
    assert!(
        db.record_registry_image_presence(registry_id, replica.id, &mismatched, unix_now() + 4)
            .await
            .is_err(),
        "mismatched object hash must fail closed on the checked existence guard"
    );
    assert!(
        db.collectible_image_snapshots(100)
            .await
            .unwrap()
            .is_empty()
    );
    let visible = db.list_system_images(registry_id).await.unwrap();
    assert_eq!(visible.len(), 2);
    let mut formats = visible
        .iter()
        .map(|image| image.format.as_str())
        .collect::<Vec<_>>();
    formats.sort_unstable();
    assert_eq!(formats, ["qcow2", "raw"]);

    let degraded = db
        .observe_surface_placement(placement.id, "degraded", "complete", 2)
        .await
        .unwrap();
    assert_eq!(
        db.list_system_images(registry_id).await.unwrap().len(),
        2,
        "canonical degraded complete placements remain readable"
    );
    let offline = db
        .update_surface_placement(
            degraded.id,
            &UpdateSurfacePlacementSpec {
                expected_version: degraded.resource_version,
                desired_state: "offline".into(),
                desired_read_enabled: true,
                read_order: degraded.read_order,
            },
        )
        .await
        .unwrap();
    assert!(
        db.list_system_images(registry_id).await.unwrap().len() == 2,
        "taking one placement offline must preserve a healthy verified replica"
    );
    db.update_surface_placement(
        offline.id,
        &UpdateSurfacePlacementSpec {
            expected_version: offline.resource_version,
            desired_state: "active".into(),
            desired_read_enabled: true,
            read_order: offline.read_order,
        },
    )
    .await
    .unwrap();
    assert_eq!(db.list_system_images(registry_id).await.unwrap().len(), 2);

    for key in root_keys {
        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &key)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !db.tombstone_surface_object(object.id, object.resource_version, unix_now())
                .await
                .unwrap(),
            "signed release root {key} must be protected from GC"
        );
    }
    snapshot.release_images.clear();
    db.apply_snapshot_with_image_presence(registry_id, &snapshot, placement.id, &[], unix_now())
        .await
        .unwrap();
    assert_eq!(
        db.collectible_image_snapshots(100).await.unwrap().len(),
        4,
        "removing signed roots reconciles stale references on every placement"
    );
    db.mark_index_empty_from_placement(registry_id, placement.id)
        .await
        .unwrap();
    let empty = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(empty.state, "empty");
    assert!(empty.error.is_none());
    assert!(empty.last_indexed_commit.is_none());
    assert!(empty.name.is_none());
    assert!(empty.description.is_none());
    assert!(empty.readme.is_none());
    assert!(db.refs_digest(registry_id).await.unwrap().is_none());
    assert!(
        db.registry_cache_stack(registry_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(db.collectible_image_snapshots(100).await.unwrap().len(), 4);
    assert!(db.list_packages(registry_id).await.unwrap().is_empty());
    assert!(db.list_releases(registry_id).await.unwrap().is_empty());
    assert!(db.list_channels(registry_id).await.unwrap().is_empty());
    assert!(db.list_roster(registry_id).await.unwrap().is_empty());
    assert!(
        db.registry_cache_stack_entries(registry_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.list_system_image_root_keys(registry_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        db.channel_floor(registry_id, "stable")
            .await
            .unwrap()
            .as_deref(),
        Some("2026.8.0"),
        "emptying derived discovery must preserve system-of-record floors"
    );
}

#[tokio::test]
async fn topology_operation_retry_is_persistently_idempotent() {
    let db = Database::open_in_memory().await.unwrap();
    let now = unix_now();
    db.backend
        .checked_batch(&[Statement::new(
            "INSERT INTO topology_operations
                     (operation_id, operation_kind, authorization_scope_key,
                      control_permission, primary_target_kind, primary_target_stable_id,
                      primary_target_generation_key, state,
                      detail_json, error, created_at, started_at, finished_at,
                      resource_version)
                     VALUES ('retry-op', 'domain_probe', 'instance', 'domain.manage',
                       'domain', 'domain-1', 1, 'failed', '{}', 'transient',
                       ?1, ?1, ?1, 3)",
            vals![now],
        )
        .expecting(1)])
        .await
        .unwrap();

    let first = db
        .mutate_topology_operation("retry-op", 3, "retry", "retry-key")
        .await
        .unwrap();
    let replay = db
        .mutate_topology_operation("retry-op", 3, "retry", "retry-key")
        .await
        .unwrap();
    assert_eq!(first.state, "pending");
    assert_eq!(first.resource_version, 4);
    assert_eq!(replay.resource_version, first.resource_version);
    assert!(
        db.mutate_topology_operation("retry-op", 3, "cancel", "retry-key")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bindings_use_only_the_typed_topology_shape() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    let id = create_test_binding(&db, org, "primary", "/srv/aos-hub").await;
    let binding = db.binding(id).await.unwrap().unwrap();
    assert_eq!(binding.name, "primary");
    assert_eq!(binding.kind, "r2");
    assert_eq!(binding.local_root_path, None);
    assert_eq!(binding.object_bucket.as_deref(), Some("test-bucket"));
    assert_eq!(binding.object_prefix.as_deref(), Some("srv/aos-hub"));
    assert_eq!(binding.access_mode.as_deref(), Some("private"));
    assert_eq!(
        db.binding_by_name(org, "primary")
            .await
            .unwrap()
            .unwrap()
            .id,
        id
    );
    assert!(db.binding_by_name(org, "nope").await.unwrap().is_none());

    create_test_binding(&db, org, "secondary", "/srv/other").await;
    let all = db.list_bindings(org).await.unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].name, "primary");
    assert_eq!(all[1].name, "secondary");
}

#[tokio::test]
async fn topology_regrant_cannot_race_a_soft_deleted_scope() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("race", "Race").await.unwrap();
    let scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;
    db.grant_consumer_scope(
        crate::db::GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &scope,
        "explicit",
        "test",
        "request:grant-before-revoke",
    )
    .await
    .unwrap();
    db.revoke_consumer_scope(
        crate::db::GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &scope,
        1,
        "test",
        "request:revoke-before-delete",
    )
    .await
    .unwrap();
    db.soft_delete_org(org_id, 100).await.unwrap();
    assert!(
        db.grant_consumer_scope(
            crate::db::GrantResource::NetworkPolicy {
                id: "instance:public",
            },
            &scope,
            "explicit",
            "test",
            "request:forbidden-regrant",
        )
        .await
        .is_err()
    );
    let events: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM consumer_scope_grant_events
                 WHERE request_id = 'request:forbidden-regrant'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(events, 0);
}

#[tokio::test]
async fn degraded_registry_placement_remains_eligible_for_publication_repair() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("publication-repair", "Publication repair")
        .await
        .unwrap();
    let binding_id =
        create_test_binding(&db, org_id, "publication-repair", "/tmp/publication-repair").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "canonical",
        "registry",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let write_generation =
        create_valid_write_credential(&db, binding_id, "secret://binding/publication-repair/v1")
            .await;
    let write_revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id,
            write_credential_generation: write_generation,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "publication-repair-write-v1".into(),
            capability_fingerprint: "publication-repair-writes".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, write_revision.revision, "valid", None, None)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, write_revision.revision)
        .await
        .unwrap();

    let ready = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_write_placements(registry_id)
            .await
            .unwrap()
            .iter()
            .map(|placement| placement.id)
            .collect::<Vec<_>>(),
        vec![placement.id]
    );

    let degraded = db
        .observe_surface_placement(
            placement.id,
            "degraded",
            "partial",
            ready.observation_version.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_write_placements(registry_id)
            .await
            .unwrap()
            .iter()
            .map(|placement| placement.id)
            .collect::<Vec<_>>(),
        vec![placement.id]
    );

    db.observe_surface_placement(
        placement.id,
        "syncing",
        "unknown",
        degraded.observation_version.unwrap(),
    )
    .await
    .unwrap();
    assert!(
        db.registry_publication_write_placements(registry_id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn registry_placement_delete_detaches_only_terminal_placement_history() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("placement-delete", "Placement delete")
        .await
        .unwrap();
    let binding_id =
        create_test_binding(&db, org_id, "placement-delete", "/tmp/placement-delete").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "retiring",
        "retiring",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let publication_id = "placementdeletepublication000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "placement-delete-generation".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        publication_id,
        &[RegistryPublicationManifestObject {
            object_key: "objects/terminal".into(),
            expected_hash: "d".repeat(64),
            expected_size: 9,
            object_kind: "immutable".into(),
        }],
    )
    .await
    .unwrap();
    let object = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "objects/terminal")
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
    db.record_registry_publication_object_presence(
        publication_id,
        object.id,
        placement.id,
        &"d".repeat(64),
        9,
        Some("terminal-etag"),
        2,
    )
    .await
    .unwrap();

    assert_eq!(
        db.surface_object_usage(object.id)
            .await
            .unwrap()
            .unwrap()
            .accounted_bytes,
        9
    );

    assert!(
        !db.delete_registry_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(placement.id).await.unwrap().is_some());
    assert_eq!(
        db.registry_publication_placement_records(publication_id)
            .await
            .unwrap()
            .len(),
        1
    );

    db.fail_registry_publication(publication_id, 3)
        .await
        .unwrap();
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO placement_delivery_manifests
                     (manifest_id, placement_id, registry_id, kind,
                      registry_publication_id, content_digest, published_at)
                     VALUES ('terminal-manifest', ?1, ?2,
                       'registry_publication', ?3, ?4, 4)",
                vals![placement.id, registry_id, publication_id, "e".repeat(64)].to_vec(),
            ),
            Statement::new(
                "INSERT INTO placement_delivery_manifest_heads
                     (placement_id, registry_id, manifest_id, updated_at)
                     VALUES (?1, ?2, 'terminal-manifest', 4)",
                vals![placement.id, registry_id].to_vec(),
            ),
        ])
        .await
        .unwrap();

    let blockers = db.surface_placement_blockers(placement.id).await.unwrap();
    assert!(blockers.object_presence);
    assert!(blockers.publication);
    assert!(!blockers.active_publication);
    // RUN-9 / RUN-17: direct deletion of an active placement is refused until
    // it transitions through `draining` (or `offline`).
    assert!(
        !db.delete_registry_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );
    db.backend
        .execute(
            "UPDATE surface_placements SET desired_state = 'draining' WHERE id = ?1",
            &vals![placement.id],
        )
        .await
        .unwrap();
    assert!(
        db.delete_registry_surface_placement(placement.id, placement.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(placement.id).await.unwrap().is_none());
    assert!(
        db.registry_publication(publication_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(db.surface_object(object.id).await.unwrap().is_some());
    assert!(
        db.registry_publication_placement_records(publication_id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn delete_surface_placement_rejects_sole_live_copy_and_allows_redundant_or_offline() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("drain-guard", "Drain Guard").await.unwrap();
    let binding_id = create_test_binding(&db, org_id, "drain-guard", "/tmp/drain-guard").await;
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "drain-cache",
            "Drain Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();

    let mut p1_spec = topology_placement(
        SurfaceTarget::BinaryCache(cache_id),
        "primary",
        "primary",
        0,
    );
    p1_spec.binding_id = binding_id;
    let p1 = db.create_surface_placement(&p1_spec).await.unwrap();

    let mut p2_spec = topology_placement(
        SurfaceTarget::BinaryCache(cache_id),
        "replica",
        "replica",
        1,
    );
    p2_spec.binding_id = binding_id;
    let p2 = db.create_surface_placement(&p2_spec).await.unwrap();

    // Seed one live cache object present ONLY on p1.
    let object = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(cache_id),
            object_key: "nar/sole-copy.nar.zst".into(),
            content_hash: Some("a".repeat(64)),
            size: Some(42),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, ?2, NULL, ?3, 'present', ?4, 42, '\"e1\"', 1, 10, 1)",
            &vals![object.id, cache_id, p1.id, "a".repeat(64)],
        )
        .await
        .unwrap();

    // In-service p1 holds the sole remaining verified copy -> deletion MUST fail closed.
    assert!(
        !db.delete_surface_placement(p1.id, p1.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(p1.id).await.unwrap().is_some());

    // Empty p3 is refused while `active`, and succeeds once marked `draining` (`RUN-9`/`RUN-17`).
    let mut p3_spec = topology_placement(
        SurfaceTarget::BinaryCache(cache_id),
        "empty-spare",
        "empty-spare",
        2,
    );
    p3_spec.binding_id = binding_id;
    let p3 = db.create_surface_placement(&p3_spec).await.unwrap();
    assert!(
        !db.delete_surface_placement(p3.id, p3.resource_version)
            .await
            .unwrap(),
        "direct deletion of an active placement must be refused"
    );
    db.backend
        .execute(
            "UPDATE surface_placements SET desired_state = 'draining' WHERE id = ?1",
            &vals![p3.id],
        )
        .await
        .unwrap();
    assert!(
        db.delete_surface_placement(p3.id, p3.resource_version)
            .await
            .unwrap()
    );

    // Once p2 ALSO has a verified present copy, p1 is no longer the sole copy.
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, ?2, NULL, ?3, 'present', ?4, 42, '\"e1\"', 1, 11, 1)",
            &vals![object.id, cache_id, p2.id, "a".repeat(64)],
        )
        .await
        .unwrap();
    // Detach p1's object_placements? Wait: object_placements has ON DELETE RESTRICT
    // or CASCADE? Check: delete_surface_placement deletes surface_placements;
    // first verify p1 passes the drain guard (and delete_registry_surface_placement
    // detaches object_placements automatically). For cache placements, once p1's
    // copy is redundant and cleaned up (or for offline/drained placement):
    // Let's also verify registry sole-copy guard directly via delete_registry_surface_placement!
    let registry_id = db
        .create_managed_registry(org_id, "", "drain-reg", "public", &[], false)
        .await
        .unwrap();
    let mut r1_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "reg-primary",
        "reg-primary",
        0,
    );
    r1_spec.binding_id = binding_id;
    let r1 = db.create_surface_placement(&r1_spec).await.unwrap();
    let mut r2_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "reg-replica",
        "reg-replica",
        1,
    );
    r2_spec.binding_id = binding_id;
    let r2 = db.create_surface_placement(&r2_spec).await.unwrap();
    let reg_obj = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "oci/blobs/sha256/sole".into(),
            content_hash: Some("b".repeat(64)),
            size: Some(64),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, NULL, ?2, ?3, 'present', ?4, 64, '\"r1\"', 1, 10, 1)",
            &vals![reg_obj.id, registry_id, r1.id, "b".repeat(64)],
        )
        .await
        .unwrap();

    // Sole live copy on active r1 -> rejected.
    assert!(
        !db.delete_registry_surface_placement(r1.id, r1.resource_version)
            .await
            .unwrap()
    );
    // RUN-17: a stale unverified presence row on active r2 older than
    // MAX_COPY_VERIFICATION_AGE_SECS MUST NOT justify deleting r1!
    let now = aos_hub_model::clock::now_unix_secs();
    let stale_observed_at = now - crate::db::MAX_COPY_VERIFICATION_AGE_SECS - 60;
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, NULL, ?2, ?3, 'present', ?4, 64, '\"r1\"', 1, ?5, 1)",
            &vals![
                reg_obj.id,
                registry_id,
                r2.id,
                "b".repeat(64),
                stale_observed_at
            ],
        )
        .await
        .unwrap();
    assert!(
        !db.delete_registry_surface_placement(r1.id, r1.resource_version)
            .await
            .unwrap(),
        "stale copy verification on sibling placement must not authorize deleting sole fresh copy"
    );

    // Refresh r2's verification timestamp within the freshness window ->
    // direct delete while r1 is still `active` is still refused (`RUN-17`),
    // and succeeds once r1 transitions to `draining`!
    db.backend
        .execute(
            "UPDATE object_placements SET observed_at = ?1 WHERE surface_object_id = ?2 AND placement_id = ?3",
            &vals![now, reg_obj.id, r2.id],
        )
        .await
        .unwrap();
    assert!(
        !db.delete_registry_surface_placement(r1.id, r1.resource_version)
            .await
            .unwrap(),
        "direct deletion of active placement r1 must be refused even with fresh sibling copy"
    );
    db.backend
        .execute(
            "UPDATE surface_placements SET desired_state = 'draining' WHERE id = ?1",
            &vals![r1.id],
        )
        .await
        .unwrap();
    assert!(
        db.delete_registry_surface_placement(r1.id, r1.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(r1.id).await.unwrap().is_none());

    // Now r2 holds the sole live copy -> rejected while active AND STILL
    // rejected when marked `offline` (offline MUST NOT bypass sole-live-copy
    // protection while no other active verified copy exists).
    assert!(
        !db.delete_registry_surface_placement(r2.id, r2.resource_version)
            .await
            .unwrap()
    );
    db.backend
        .execute(
            "UPDATE surface_placements SET desired_state = 'offline' WHERE id = ?1",
            &vals![r2.id],
        )
        .await
        .unwrap();
    assert!(
        !db.delete_registry_surface_placement(r2.id, r2.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(r2.id).await.unwrap().is_some());

    // Once the sole object is no longer present on r2 (e.g. drained/evicted),
    // deletion succeeds cleanly.
    db.backend
        .execute(
            "UPDATE object_placements SET state = 'missing' WHERE placement_id = ?1",
            &vals![r2.id],
        )
        .await
        .unwrap();
    assert!(
        db.delete_registry_surface_placement(r2.id, r2.resource_version)
            .await
            .unwrap()
    );
    assert!(db.surface_placement(r2.id).await.unwrap().is_none());

    // NEW-CACHE-5 / PUB-L1: an object belonging to a pinned `retired`
    // publication (referenced by `release_bundle_publications`) must also block
    // deleting its sole remaining placement.
    let mut r3_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "reg-pinned-retired",
        "reg-pinned-retired",
        2,
    );
    r3_spec.binding_id = binding_id;
    let r3 = db.create_surface_placement(&r3_spec).await.unwrap();
    db.create_registry_publication(&crate::db::NewRegistryPublication {
        publication_id: "pub-pinned-retired".into(),
        registry_id,
        generation: "gen-pinned-retired".into(),
        manifest_digest: "c".repeat(64),
        refs_digest: "d".repeat(64),
        default_commit: Some("e".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.backend
        .execute(
            "UPDATE registry_publications SET state = 'retired', completed_at = 10, retired_at = 11
             WHERE publication_id = 'pub-pinned-retired'",
            &[],
        )
        .await
        .unwrap();
    let pinned_obj = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: "objects/pinned-retired".into(),
            content_hash: Some("f".repeat(64)),
            size: Some(32),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO registry_publication_objects
               (publication_id, registry_id, surface_object_id, object_kind,
                expected_hash, expected_size)
             VALUES ('pub-pinned-retired', ?1, ?2, 'immutable', ?3, 32)",
            &vals![registry_id, pinned_obj.id, "f".repeat(64)],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, NULL, ?2, ?3, 'present', ?4, 32, '\"r3\"', 1, 10, 1)",
            &vals![pinned_obj.id, registry_id, r3.id, "f".repeat(64)],
        )
        .await
        .unwrap();
    db.admit_release_bundle(
        &crate::db::NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "2026.08.0".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: "e".repeat(64),
            staging_deployment_id: "staging".into(),
            production_deployment_id: "prod".into(),
        },
        "pub-pinned-retired",
        12,
    )
    .await
    .unwrap();
    db.record_release_bundle_publication(
        &crate::db::NewReleaseBundlePublication {
            bundle_digest: "1".repeat(64),
            registry_id,
            environment: "staging".into(),
            publication_id: "pub-pinned-retired".into(),
            deployment_id: "staging".into(),
            receipt_digest: "3".repeat(64),
            receipt_json: "{}".into(),
            staging_receipt_digest: None,
        },
        13,
    )
    .await
    .unwrap();
    assert!(
        !db.delete_registry_surface_placement(r3.id, r3.resource_version)
            .await
            .unwrap(),
        "placement holding sole copy of a pinned retired publication object must not be deleted"
    );
}

#[tokio::test]
async fn retiring_a_placement_commits_its_update_and_operation_together() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("retire", "Retire").await.unwrap();
    let binding_id = create_test_binding(&db, org_id, "retire", "/tmp/retire").await;
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "retire-cache",
            "Retire",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let mut spec = topology_placement(
        SurfaceTarget::BinaryCache(cache_id),
        "primary",
        "primary",
        0,
    );
    spec.binding_id = binding_id;
    let placement = db.create_surface_placement(&spec).await.unwrap();

    let plan = db
        .create_topology_plan(&NewTopologyPlan {
            plan_id: "plan:retire".to_owned(),
            plan_kind: "drain_placement".to_owned(),
            actor_kind: "system".to_owned(),
            actor_id: None,
            actor_incarnation: None,
            actor_label: "system:test".to_owned(),
            scope: "instance".to_owned(),
            input_versions_json: "{}".to_owned(),
            effects_json: "[]".to_owned(),
            warnings_json: "[]".to_owned(),
            confirmation_hash: Some("hash".to_owned()),
            request_idempotency_key: Some("request:retire".to_owned()),
            expires_at: unix_now() + 300,
        })
        .await
        .unwrap();
    let commit = AtomicPlanCommit {
        plan_id: &plan.plan_id,
        plan_kind: &plan.plan_kind,
        apply_idempotency_key: "apply:retire",
        result_json: "{}",
        applied_at: unix_now(),
        actor_kind: "system",
        actor_id: None,
        actor_incarnation: None,
        confirmation_hash: Some("hash"),
        required_permission: None,
    };
    let update = UpdateSurfacePlacementSpec {
        expected_version: placement.resource_version,
        desired_state: "draining".to_owned(),
        desired_read_enabled: false,
        read_order: placement.read_order,
    };
    let operation = |version| NewTopologyOperation {
        operation_id: "operation:retire".to_owned(),
        operation_kind: "drain_placement".to_owned(),
        control_permission: aos_hub_model::domain::Permission::StorageManage,
        targets: vec![NewTopologyOperationTarget {
            role: "primary".to_owned(),
            target: NewTopologyOperationTargetRef::Placement(placement.id),
            generation_key: version,
            configuration_digest: String::new(),
        }],
        detail_json: "{}".to_owned(),
        progress_total: None,
    };

    // The operation follows the placement version that the batch writes, so
    // naming the version it replaces is refused and changes nothing.
    let stale = operation(placement.resource_version);
    assert!(
        db.drain_surface_placement_with_plan(placement.id, &update, &stale, unix_now(), &commit)
            .await
            .is_err()
    );
    let next = operation(placement.resource_version + 1);
    let created = db
        .drain_surface_placement_with_plan(placement.id, &update, &next, unix_now(), &commit)
        .await
        .unwrap();
    assert_eq!(created.state, "pending");

    let retired = db.surface_placement(placement.id).await.unwrap().unwrap();
    assert_eq!(retired.desired_state, "draining");
    assert_eq!(retired.resource_version, placement.resource_version + 1);
}

async fn assert_canonical_release_images_deduplicate_and_resolve(db: &Database) {
    use aos_registry_format::manifest::{
        ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
        ImageDelivery, ImageTarget, canonical_release_image_metadata_object_key,
        canonical_release_image_object_key,
    };

    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "canonical-images", "public", &[], false)
        .await
        .unwrap();
    let binding_id = create_test_binding(db, org_id, "local-canonical", "/tmp/canonical").await;
    let mut placement = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "canonical-images",
        0,
    );
    placement.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement).await.unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let release = "2026.9.0-dev.1";
    let publication_id = "pub-canonical-images";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "canonical-gen-1".into(),
        default_commit: Some("a".repeat(64)),
        refs_digest: "b".repeat(64),
        manifest_digest: "c".repeat(64),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: unix_now(),
    })
    .await
    .unwrap();

    let meta_key =
        canonical_release_image_metadata_object_key("edge", release, "server", "x86_64-linux")
            .unwrap();
    let meta_hash = "1".repeat(64);
    let logical_hash = "2".repeat(64);
    let mut images = Vec::new();
    let mut presence = vec![VerifiedRegistryImageObject {
        object_key: meta_key.clone(),
        sha256: meta_hash.clone(),
        byte_size: 256,
        strong_etag: "\"etag-meta\"".into(),
    }];

    for (format, filename, media_type, compression, targets, digest_ch, size) in [
        (
            "raw",
            "aos.raw.zst",
            "application/vnd.aos.disk-image.raw+zstd",
            ImageCompression::Zstd,
            vec![ImageTarget::BareMetal],
            "3",
            1024_u64,
        ),
        (
            "qcow2",
            "aos.qcow2",
            "application/vnd.aos.disk-image.qcow2",
            ImageCompression::None,
            vec![ImageTarget::QemuKvm, ImageTarget::Openstack],
            "4",
            2048_u64,
        ),
        (
            "vmdk",
            "aos.vmdk",
            "application/x-vmdk",
            ImageCompression::None,
            vec![ImageTarget::Vmware],
            "5",
            3072_u64,
        ),
        (
            "vhd",
            "aos.vhd",
            "application/vnd.aos.disk-image.vhd",
            ImageCompression::None,
            vec![ImageTarget::HyperV],
            "6",
            4096_u64,
        ),
    ] {
        let disk_key =
            canonical_release_image_object_key("edge", release, "server", "x86_64-linux", format)
                .unwrap();
        let disk_hash = digest_ch.repeat(64);
        presence.push(VerifiedRegistryImageObject {
            object_key: disk_key.clone(),
            sha256: disk_hash.clone(),
            byte_size: size as i64,
            strong_etag: format!("\"etag-{format}\""),
        });
        images.push(IndexedSystemImage {
            package: "server".into(),
            release: release.into(),
            platform: "x86_64-linux".into(),
            format: format.into(),
            store_path: String::new(),
            nar_hash: String::new(),
            nar_size: 0,
            delivery: ImageDelivery {
                schema_version: 3,
                release: release.into(),
                platform: "x86_64-linux".into(),
                architecture: "x86_64".into(),
                logical_image_id: logical_hash.clone(),
                logical_disk_sha256: logical_hash.clone(),
                filename: filename.into(),
                object_key: disk_key,
                media_type: media_type.into(),
                compression,
                byte_size: size,
                sha256: disk_hash,
                compatible_targets: targets,
                artifact_contract: ImageArtifactContractReference {
                    schema: "aos.image.metadata/v2".into(),
                    document: ImageArtifactContractDocumentReference {
                        filename: "image-info.json".into(),
                        object_key: meta_key.clone(),
                        store_path: String::new(),
                        nar_hash: String::new(),
                        nar_size: 0,
                        media_type: "application/vnd.aos.image-info+json".into(),
                        byte_size: 256,
                        sha256: meta_hash.clone(),
                    },
                    artifacts: None,
                },
            },
        });
    }

    db.admit_registry_publication_manifest_objects(
        registry_id,
        publication_id,
        &presence
            .iter()
            .map(|object| RegistryPublicationManifestObject {
                object_key: object.object_key.clone(),
                expected_hash: object.sha256.clone(),
                expected_size: object.byte_size,
                object_kind: "immutable".into(),
            })
            .collect::<Vec<_>>(),
    )
    .await
    .unwrap();
    for object in &presence {
        let surface_obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &object.object_key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            publication_id,
            surface_obj.id,
            placement.id,
            &object.sha256,
            object.byte_size,
            Some(&object.strong_etag),
            unix_now(),
        )
        .await
        .unwrap();
    }
    db.backend
        .checked_batch(&[
            Statement::new(
                "UPDATE registry_publications
                     SET state = 'ready', completed_at = ?2
                     WHERE publication_id = ?1",
                vals![publication_id, unix_now()],
            )
            .expecting(1),
            Statement::new(
                "UPDATE registry_publication_placements
                     SET state = 'ready', observed_at = ?3
                     WHERE publication_id = ?1 AND placement_id = ?2",
                vals![publication_id, placement.id, unix_now()],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    assert!(
        db.registry_publication_has_canonical_release_images(publication_id)
            .await
            .unwrap()
    );
    let prefix_objects = db
        .registry_publication_objects_by_prefix(
            publication_id,
            &format!("releases/edge/{release}/images/"),
        )
        .await
        .unwrap();
    assert_eq!(prefix_objects.len(), 5);

    let snapshot = IndexSnapshot {
        commit: "a".repeat(64),
        name: "Canonical".into(),
        releases: vec![ReleaseRow {
            semver: release.into(),
            tag_oid: "9".repeat(64),
            commit_oid: "a".repeat(64),
            signer: Some("signer".into()),
            tagged_at: Some(100),
            pack_present: false,
        }],
        release_images: vec![ReleaseImageSnapshot {
            release_tag: release.into(),
            source_commit: "a".repeat(64),
            verified_tag_oid: "9".repeat(64),
            catalog_digest: "8".repeat(64),
            images,
        }],
        refs_digest: Some("b".repeat(64)),
        ..Default::default()
    };
    db.apply_snapshot_with_image_presence(
        registry_id,
        &snapshot,
        placement.id,
        &presence,
        unix_now(),
    )
    .await
    .unwrap();

    let visible = db.list_system_images(registry_id).await.unwrap();
    assert_eq!(visible.len(), 4);
    assert!(visible.iter().all(|img| img.store_path.is_empty()));
    assert!(
        visible
            .iter()
            .all(|img| img.delivery.is_release_surface_direct())
    );

    // Sibling formats share one immutable metadata object; looking it up by key
    // must resolve cleanly without falsely reporting ambiguity.
    match db
        .system_image_object_by_key(registry_id, &meta_key)
        .await
        .unwrap()
    {
        Some(IndexedSystemImageObject::ImageInfo(image)) => {
            assert_eq!(image.delivery.artifact_contract.document.sha256, meta_hash);
        }
        other => panic!("expected shared ImageInfo object, got {other:?}"),
    }
    let qcow2_key =
        canonical_release_image_object_key("edge", release, "server", "x86_64-linux", "qcow2")
            .unwrap();
    match db
        .system_image_object_by_key(registry_id, &qcow2_key)
        .await
        .unwrap()
    {
        Some(IndexedSystemImageObject::Disk(image)) => {
            assert_eq!(image.format, "qcow2");
            assert_eq!(image.delivery.filename, "aos.qcow2");
        }
        other => panic!("expected Disk object, got {other:?}"),
    }
}

#[tokio::test]
async fn canonical_release_images_deduplicate_shared_metadata_roots_and_resolve_cleanly() {
    let db = Database::open_in_memory().await.unwrap();
    assert_canonical_release_images_deduplicate_and_resolve(&db).await;
}

#[tokio::test]
async fn registry_publication_verified_objects_at_placement_merges_multi_chunk_batches() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("batch-chunk-org", "Batch Chunk Org")
        .await
        .unwrap();
    let binding_id =
        create_test_binding(&db, org_id, "batch-chunk-binding", "/tmp/batch-chunk").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "batch-chunk-reg", "public", &[], false)
        .await
        .unwrap();
    let mut placement_spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "primary",
        0,
    );
    placement_spec.binding_id = binding_id;
    let placement = db.create_surface_placement(&placement_spec).await.unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let pub_id = "pub-chunk-105";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-chunk-1".into(),
        manifest_digest: "e".repeat(64),
        refs_digest: "f".repeat(64),
        default_commit: Some("a".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 1,
    })
    .await
    .unwrap();

    // Admit 105 distinct immutable objects (> MAX_BIND_KEYS = 98) so the query
    // exercises at least 2 SQL chunks while staying <= 100 bind params per query.
    let manifest_objects: Vec<RegistryPublicationManifestObject> = (0..105)
        .map(|idx| RegistryPublicationManifestObject {
            object_key: format!("objects/chunk/{idx:03}.bin"),
            expected_hash: format!("{idx:064x}"),
            expected_size: 100 + idx as i64,
            object_kind: "immutable".into(),
        })
        .collect();
    db.admit_registry_publication_manifest_objects(registry_id, pub_id, &manifest_objects)
        .await
        .unwrap();
    for entry in &manifest_objects {
        let obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &entry.object_key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            pub_id,
            obj.id,
            placement.id,
            &entry.expected_hash,
            entry.expected_size,
            Some("\"etag-chunk\""),
            2,
        )
        .await
        .unwrap();
    }
    db.advance_registry_publication(pub_id, "preparing", "writing_pointers", 3)
        .await
        .unwrap();
    let updated = db.surface_placement(placement.id).await.unwrap().unwrap();
    let updated = db
        .begin_registry_pointer_advance(
            pub_id,
            updated.id,
            updated.resource_version,
            updated.watermark_resource_version.unwrap(),
            4,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        pub_id,
        updated.id,
        updated.resource_version,
        updated.watermark_resource_version.unwrap(),
        5,
    )
    .await
    .unwrap();
    let state = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(registry_id, pub_id, state.resource_version, 6)
        .await
        .unwrap();

    // Request all 105 committed keys (plus a duplicate and an absent key).
    let mut query_keys: Vec<String> = manifest_objects
        .iter()
        .map(|entry| entry.object_key.clone())
        .collect();
    query_keys.push(manifest_objects[0].object_key.clone());
    query_keys.push("objects/chunk/absent.bin".into());

    let result = db
        .registry_publication_verified_objects_at_placement(pub_id, placement.id, &query_keys)
        .await
        .unwrap();
    assert_eq!(result.len(), 105);
    assert!(!result.contains_key("objects/chunk/absent.bin"));
    for entry in &manifest_objects {
        let verified = &result[&entry.object_key];
        assert_eq!(verified.sha256, entry.expected_hash);
        assert_eq!(verified.byte_size, entry.expected_size);
        assert_eq!(verified.strong_etag, "\"etag-chunk\"");
    }
}

#[test]
fn registry_image_presence_upsert_is_mysql_dialect_safe() {
    let object = VerifiedRegistryImageObject {
        object_key: "releases/edge/2026.12.0/images/server/x86_64-linux/raw".into(),
        sha256: "a".repeat(64),
        byte_size: 4096,
        strong_etag: "\"etag-v1\"".into(),
    };
    let statements =
        Database::registry_image_presence_statements(10, 20, &[object], 1_700_000_000).unwrap();

    let upsert = statements
        .iter()
        .find(|stmt| stmt.statement.sql.contains("INSERT INTO object_placements"))
        .expect("expected object_placements upsert statement");
    assert_eq!(
        upsert.expected_rows, None,
        "upsert must be unchecked so MySQL ON DUPLICATE KEY UPDATE rows_affected=2/0 does not fail"
    );

    let guard = statements
        .iter()
        .find(|stmt| {
            stmt.statement
                .sql
                .contains("UPDATE surface_objects SET resource_version = resource_version")
        })
        .expect("expected paired surface_objects existence guard");
    assert_eq!(
        guard.expected_rows,
        Some(1),
        "paired existence/presence guard must expect exactly one matched row"
    );

    let mysql_sql = crate::dialect::Dialect::Mysql
        .translate(&upsert.statement.sql)
        .unwrap()
        .sql;
    let dup_pos = mysql_sql
        .find("ON DUPLICATE KEY UPDATE")
        .expect("expected MySQL ON DUPLICATE KEY UPDATE translation");
    let assignments = &mysql_sql[dup_pos + "ON DUPLICATE KEY UPDATE".len()..];
    assert!(assignments.contains("VALUES(observed_hash)"));

    // Split top-level `col = expr` assignments (none of the CASE expressions
    // contain commas) so we verify exact left-to-right MySQL evaluation order.
    let lhs_columns: Vec<&str> = assignments
        .split(',')
        .map(|clause| {
            clause
                .split_once('=')
                .expect("expected `column = expr` assignment")
                .0
                .trim()
        })
        .collect();

    let earliest_predicate_write = ["state", "observed_hash", "observed_size", "etag"]
        .into_iter()
        .map(|col| {
            lhs_columns
                .iter()
                .position(|lhs| *lhs == col)
                .unwrap_or_else(|| panic!("missing predicate column write `{col}`"))
        })
        .min()
        .unwrap();

    for provenance_col in [
        "direct_upload_session_id",
        "provider_version",
        "observed_placement_resource_version",
        "observed_write_spec_version",
        "observed_binding_resource_version",
    ] {
        let pos = lhs_columns
            .iter()
            .position(|lhs| *lhs == provenance_col)
            .unwrap_or_else(|| panic!("missing provenance assignment `{provenance_col}`"));
        assert!(
            pos < earliest_predicate_write,
            "`{provenance_col}` must precede predicate column writes for MySQL left-to-right evaluation"
        );
    }
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_canonical_release_images_deduplicate_shared_metadata_roots_and_presence() {
    let Ok(url) = std::env::var("AOS_HUB_TEST_PG_URL") else {
        eprintln!("live PostgreSQL canonical release image test was not run");
        return;
    };
    let db = Database::connect(&url).await.unwrap();
    assert_canonical_release_images_deduplicate_and_resolve(&db).await;
}
