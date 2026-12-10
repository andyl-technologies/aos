//! Caches regression cases and contract checks.

use super::*;

#[tokio::test]
async fn native_reference_schema_refuses_released_production_versions_without_schema_writes() {
    // Historical version numbers cannot authorize serving under a new identity.
    // Refusal must preserve each released catalogue and its bookkeeping.
    for baseline_version in [1, 2, 3, 4, 5] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hub.db");
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE schema_version (version INTEGER NOT NULL);")
            .unwrap();
        for migration in &MIGRATIONS[..baseline_version] {
            connection.execute_batch(migration).unwrap();
        }
        connection
            .execute(
                "INSERT INTO schema_version VALUES (?1)",
                [baseline_version as i64],
            )
            .unwrap();

        let catalogue = |connection: &Connection| {
            connection
                .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")
                .unwrap()
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let before = catalogue(&connection);
        drop(connection);

        let error = match Database::open(&path).await {
            Ok(_) => panic!("historical schema unexpectedly opened for serving"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("explicitly initialize a new canonical database")
        );
        let connection = Connection::open(&path).unwrap();
        let version: i64 = connection
            .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, baseline_version as i64);
        assert_eq!(catalogue(&connection), before);
    }
}

#[tokio::test]
async fn standalone_cache_slugs_cannot_collide_with_stable_ids() {
    let db = Database::open_in_memory().await.unwrap();
    let error = db
        .create_binary_cache(
            None,
            "cache:0123456789abcdef0123456789abcdef",
            "Ambiguous cache",
            "private",
            40,
            "zstd",
            false,
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("invalid standalone cache slug"));
}

#[tokio::test]
async fn scope_operation_inventory_includes_only_descendant_scopes() {
    let db = Database::open_in_memory().await.unwrap();
    let acme_id = db
        .create_org("acme-operations", "Acme Operations")
        .await
        .unwrap();
    let other_id = db
        .create_org("other-operations", "Other Operations")
        .await
        .unwrap();
    let acme_scope = db.org_by_id(acme_id).await.unwrap().unwrap().stable_id;

    let acme_registry_id = db
        .create_managed_registry(acme_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let acme_registry = db.registry_by_id(acme_registry_id).await.unwrap().unwrap();
    let acme_cache_id = db
        .create_binary_cache(
            Some(acme_id),
            "acme-operations/cache",
            "Cache",
            "private",
            0,
            "zstd",
            false,
        )
        .await
        .unwrap();
    let acme_cache = db.binary_cache_by_id(acme_cache_id).await.unwrap().unwrap();
    let other_registry_id = db
        .create_managed_registry(other_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let other_registry = db.registry_by_id(other_registry_id).await.unwrap().unwrap();

    let now = unix_now();
    let operation = |id: &str, scope: &str, kind: &str, target: &str| {
        Statement::new(
            "INSERT INTO topology_operations
                   (operation_id, operation_kind, authorization_scope_key,
                    control_permission, primary_target_kind, primary_target_stable_id,
                    state, detail_json, created_at)
                 VALUES (?1, 'test_operation', ?2, 'read', ?3, ?4, 'pending', '{}', ?5)",
            vals![id, scope, kind, target, now],
        )
        .expecting(1)
    };
    db.backend
        .checked_batch(&[
            operation(
                "operation-a",
                &acme_registry.scope_key,
                "registry",
                &acme_registry.stable_id,
            ),
            operation(
                "operation-c",
                &acme_cache.scope_key,
                "binary_cache",
                &acme_cache.stable_id,
            ),
            operation(
                "operation-b",
                &other_registry.scope_key,
                "registry",
                &other_registry.stable_id,
            ),
        ])
        .await
        .unwrap();

    let first = db
        .list_scope_topology_operations_page(&acme_scope, None, 1, None)
        .await
        .unwrap();
    assert_eq!(first.records[0].operation_id, "operation-a");
    assert_eq!(first.next_cursor.as_deref(), Some("operation-a"));

    let second = db
        .list_scope_topology_operations_page(&acme_scope, None, 1, first.next_cursor.as_deref())
        .await
        .unwrap();
    assert_eq!(second.records[0].operation_id, "operation-c");
    assert!(second.next_cursor.is_none());

    let instance = db
        .list_scope_topology_operations_page("instance", None, 10, None)
        .await
        .unwrap();
    assert_eq!(instance.records.len(), 3);
    assert!(
        db.list_scope_topology_operations_page(&acme_scope, None, 10, Some("operation-b"),)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn caches_crud_and_servable_filter() {
    let (db, org, _binding) = cache_fixture().await;
    let id = db
        .create_binary_cache(
            Some(org),
            "acme-cache",
            "Acme Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    // Duplicate slug is rejected independently of physical placement.
    assert!(
        db.create_binary_cache(None, "acme-cache", "x", "public", 40, "zstd", true)
            .await
            .is_err()
    );
    let c = db
        .binary_cache_by_slug("acme-cache")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.id, id);
    assert_eq!(c.org_id, Some(org));
    assert!(c.want_mass_query);
    assert_eq!(
        db.binary_cache_by_id(id).await.unwrap().unwrap().slug,
        "acme-cache"
    );

    // An instance-level standalone cache (no org).
    db.create_binary_cache(None, "standalone", "Standalone", "public", 30, "xz", false)
        .await
        .unwrap();
    assert_eq!(db.list_binary_caches().await.unwrap().len(), 2);
    assert_eq!(db.list_binary_caches_for_org(org).await.unwrap().len(), 1);

    db.update_binary_cache(id, "Renamed", "private", 10, "none", false)
        .await
        .unwrap();
    let c = db.binary_cache_by_id(id).await.unwrap().unwrap();
    assert_eq!(c.name, "Renamed");
    assert_eq!(c.visibility, "private");
    assert_eq!(c.priority, 10);
    assert!(!c.want_mass_query);

    // Soft-delete drops it from the servable list; hard-delete removes the row.
    assert!(
        db.soft_delete_binary_cache(id, unix_now() + 100)
            .await
            .unwrap()
    );
    assert_eq!(db.list_binary_caches().await.unwrap().len(), 1);
    assert!(db.delete_binary_cache(id).await.unwrap());
    assert!(db.binary_cache_by_id(id).await.unwrap().is_none());
}

#[tokio::test]
async fn list_caches_excludes_soft_deleted_org() {
    let (db, org, _binding) = cache_fixture().await;
    db.create_binary_cache(Some(org), "owned", "Owned", "public", 40, "zstd", true)
        .await
        .unwrap();
    db.create_binary_cache(None, "standalone", "Standalone", "public", 40, "zstd", true)
        .await
        .unwrap();
    assert_eq!(db.list_binary_caches().await.unwrap().len(), 2);
    // Soft-deleting the org drops its cache from the servable list; the
    // instance-level (org_id IS NULL) cache still passes.
    assert!(db.soft_delete_org(org, 86_400).await.unwrap());
    let live = db.list_binary_caches().await.unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].slug, "standalone");
}

#[tokio::test]
async fn registry_publication_inventory_is_stable_and_filter_bound() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("publication-history", &[], false)
        .await
        .unwrap();
    for ordinal in 1..=3 {
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: format!("publication-history-{ordinal}"),
            registry_id,
            generation: format!("generation-{ordinal}"),
            manifest_digest: format!("{ordinal:064x}"),
            refs_digest: format!("{:064x}", ordinal + 10),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
    }
    db.fail_registry_publication("publication-history-2", unix_now())
        .await
        .unwrap();

    let first = db
        .list_registry_publications_page(registry_id, None, 1, None)
        .await
        .unwrap();
    assert_eq!(first.records[0].ordinal, 3);
    assert_eq!(first.next_cursor, Some(3));
    let second = db
        .list_registry_publications_page(registry_id, None, 1, first.next_cursor)
        .await
        .unwrap();
    assert_eq!(second.records[0].ordinal, 2);

    let failed = db
        .list_registry_publications_page(registry_id, Some("failed"), 10, None)
        .await
        .unwrap();
    assert_eq!(failed.records.len(), 1);
    assert_eq!(failed.records[0].publication_id, "publication-history-2");
    assert!(
        db.list_registry_publications_page(registry_id, Some("failed"), 10, Some(3))
            .await
            .is_err()
    );

    let retried = db
        .retry_failed_registry_publication("publication-history-2", unix_now())
        .await
        .unwrap();
    assert_eq!(retried.state, "preparing");
    assert!(
        db.retry_failed_registry_publication("publication-history-2", unix_now())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn failed_publication_clears_pending_watermark_and_atomic_commit_promotes_head() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("pub-watermark-org", "Pub watermark org")
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "pub-watermark-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("pub-watermark-bucket"),
            Some("registry"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "main".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let pub1 = "pub-watermark-fail-0001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub1.into(),
        registry_id,
        generation: "gen-1".into(),
        manifest_digest: "1".repeat(64),
        refs_digest: "2".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub1.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 2,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        pub1,
        &[
            RegistryPublicationManifestObject {
                object_key: "objects/blob-1".into(),
                expected_hash: "a".repeat(64),
                expected_size: 10,
                object_kind: "immutable".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "info/refs".into(),
                expected_hash: "b".repeat(64),
                expected_size: 12,
                object_kind: "mutable_pointer".into(),
            },
        ],
    )
    .await
    .unwrap();
    let imm = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "objects/blob-1")
        .await
        .unwrap()
        .unwrap();
    let ptr = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "info/refs")
        .await
        .unwrap()
        .unwrap();
    db.record_registry_publication_object_presence(
        pub1,
        imm.id,
        placement.id,
        &"a".repeat(64),
        10,
        Some("etag-imm"),
        3,
    )
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(pub1, "preparing", "writing_pointers", 4)
            .await
            .unwrap()
    );

    // Begin pointer advance sets `pending_publication_id = pub1`.
    let wv = placement.watermark_resource_version.unwrap();
    let during_ptr = db
        .begin_registry_pointer_advance(pub1, placement.id, placement.resource_version, wv, 5)
        .await
        .unwrap();
    assert_eq!(during_ptr.mutable_publication_id, None);
    let pending_before_fail: Option<String> = db
        .backend
        .query_opt(
            "SELECT pending_publication_id FROM registry_placement_publication_watermarks
             WHERE placement_id = ?1",
            &vals![placement.id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(pending_before_fail.as_deref(), Some(pub1));

    // PUB-P2: failing during `writing_pointers` clears `pending_publication_id`
    // while keeping `mutable_publication_id = NULL` (fail-closed).
    db.fail_registry_publication(pub1, 6).await.unwrap();
    let wm_after_fail = db
        .backend
        .query_opt(
            "SELECT mutable_publication_id, pending_publication_id, resource_version
             FROM registry_placement_publication_watermarks WHERE placement_id = ?1",
            &vals![placement.id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(wm_after_fail.get::<Option<String>>(0).unwrap(), None);
    assert_eq!(wm_after_fail.get::<Option<String>>(1).unwrap(), None);
    let wv_after_fail = wm_after_fail.get::<i64>(2).unwrap();
    assert!(wv_after_fail > during_ptr.watermark_resource_version.unwrap());

    // PUB-P8: retrying the failed publication succeeds through pointer advance
    // and atomic commit without deadlocking on `pending_publication_id`.
    let retried = db.retry_failed_registry_publication(pub1, 7).await.unwrap();
    assert_eq!(retried.state, "preparing");
    assert!(
        db.advance_registry_publication(pub1, "preparing", "writing_pointers", 8)
            .await
            .unwrap()
    );
    db.record_registry_publication_object_presence(
        pub1,
        ptr.id,
        placement.id,
        &"b".repeat(64),
        12,
        Some("etag-ptr"),
        9,
    )
    .await
    .unwrap();
    let refreshed = db.surface_placement(placement.id).await.unwrap().unwrap();
    let begun = db
        .begin_registry_pointer_advance(
            pub1,
            refreshed.id,
            refreshed.resource_version,
            refreshed.watermark_resource_version.unwrap(),
            10,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        pub1,
        begun.id,
        begun.resource_version,
        begun.watermark_resource_version.unwrap(),
        11,
    )
    .await
    .unwrap();
    db.promote_registry_publication_mutable_objects(pub1)
        .await
        .unwrap();

    // PUB-P4: stale head CAS rolls back BOTH `state = 'ready'` and head flip.
    let head = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        db.commit_ready_registry_publication(registry_id, pub1, head.resource_version + 99, 12)
            .await
            .is_err()
    );
    assert_eq!(
        db.registry_publication(pub1).await.unwrap().unwrap().state,
        "writing_pointers"
    );

    // Matching head CAS commits BOTH `ready` and head flip atomically.
    let committed = db
        .commit_ready_registry_publication(registry_id, pub1, head.resource_version, 12)
        .await
        .unwrap();
    assert_eq!(committed.current_publication_id.as_deref(), Some(pub1));
    assert_eq!(
        db.registry_publication(pub1).await.unwrap().unwrap().state,
        "ready"
    );

    // Also verify a brand-new publication after a pointer-phase failure succeeds.
    let pub2 = "pub-watermark-fail-0002";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub2.into(),
        registry_id,
        generation: "gen-2".into(),
        manifest_digest: "3".repeat(64),
        refs_digest: "4".repeat(64),
        default_commit: None,
        parent_publication_id: Some(pub1.into()),
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub2.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 13,
    })
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(pub2, "preparing", "writing_pointers", 14)
            .await
            .unwrap()
    );
    let p_before_pub2 = db.surface_placement(placement.id).await.unwrap().unwrap();
    db.begin_registry_pointer_advance(
        pub2,
        p_before_pub2.id,
        p_before_pub2.resource_version,
        p_before_pub2.watermark_resource_version.unwrap(),
        15,
    )
    .await
    .unwrap();
    db.fail_registry_publication(pub2, 16).await.unwrap();

    let pub3 = "pub-watermark-recover-0003";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub3.into(),
        registry_id,
        generation: "gen-3".into(),
        manifest_digest: "5".repeat(64),
        refs_digest: "6".repeat(64),
        default_commit: None,
        parent_publication_id: Some(pub1.into()),
    })
    .await
    .unwrap();
    db.set_registry_publication_object(&SetRegistryPublicationObject {
        publication_id: pub3.into(),
        surface_object_id: ptr.id,
        object_kind: "mutable_pointer".into(),
        expected_hash: "c".repeat(64),
        expected_size: 12,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub3.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 17,
    })
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(pub3, "preparing", "writing_pointers", 18)
            .await
            .unwrap()
    );
    db.record_registry_publication_object_presence(
        pub3,
        ptr.id,
        placement.id,
        &"c".repeat(64),
        12,
        Some("etag-ptr-3"),
        19,
    )
    .await
    .unwrap();
    let p_before_pub3 = db.surface_placement(placement.id).await.unwrap().unwrap();
    let begun_pub3 = db
        .begin_registry_pointer_advance(
            pub3,
            p_before_pub3.id,
            p_before_pub3.resource_version,
            p_before_pub3.watermark_resource_version.unwrap(),
            19,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        pub3,
        begun_pub3.id,
        begun_pub3.resource_version,
        begun_pub3.watermark_resource_version.unwrap(),
        20,
    )
    .await
    .unwrap();
    db.promote_registry_publication_mutable_objects(pub3)
        .await
        .unwrap();
    let head_before_pub3 = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    let committed_pub3 = db
        .commit_ready_registry_publication(registry_id, pub3, head_before_pub3.resource_version, 21)
        .await
        .unwrap();
    assert_eq!(committed_pub3.current_publication_id.as_deref(), Some(pub3));
    assert_eq!(
        db.registry_publication(pub3).await.unwrap().unwrap().state,
        "ready"
    );
    // PUB-P4: committing pub3 atomically retires previous head pub1 and its placements.
    assert_eq!(
        db.registry_publication(pub1).await.unwrap().unwrap().state,
        "retired"
    );
    let pub1_placements = db
        .registry_publication_placement_records(pub1)
        .await
        .unwrap();
    assert!(pub1_placements.iter().all(|row| row.state == "retired"));
}

#[tokio::test]
async fn immutable_object_presence_is_rejected_during_writing_pointers() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("pub-p7-org", "Pub P7 org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "pub-p7-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("pub-p7-bucket"),
            Some("registry"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "main".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let pub_id = "pub-p7-immutable-guard-0001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-p7".into(),
        manifest_digest: "7".repeat(64),
        refs_digest: "8".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: pub_id.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 2,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        pub_id,
        &[
            RegistryPublicationManifestObject {
                object_key: "objects/imm-late".into(),
                expected_hash: "c".repeat(64),
                expected_size: 20,
                object_kind: "immutable".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "info/refs".into(),
                expected_hash: "d".repeat(64),
                expected_size: 16,
                object_kind: "mutable_pointer".into(),
            },
        ],
    )
    .await
    .unwrap();
    let imm = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "objects/imm-late")
        .await
        .unwrap()
        .unwrap();
    let ptr = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "info/refs")
        .await
        .unwrap()
        .unwrap();

    assert!(
        db.advance_registry_publication(pub_id, "preparing", "writing_pointers", 3)
            .await
            .unwrap()
    );

    // PUB-P7: immutable presence is refused once in `writing_pointers`.
    assert!(
        db.record_registry_publication_object_presence(
            pub_id,
            imm.id,
            placement.id,
            &"c".repeat(64),
            20,
            Some("etag-late"),
            4,
        )
        .await
        .is_err()
    );

    // Mutable pointer presence remains allowed during `writing_pointers`.
    db.record_registry_publication_object_presence(
        pub_id,
        ptr.id,
        placement.id,
        &"d".repeat(64),
        16,
        Some("etag-ptr"),
        5,
    )
    .await
    .unwrap();
}
