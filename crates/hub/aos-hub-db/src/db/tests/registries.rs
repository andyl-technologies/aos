//! Registries regression cases and contract checks.

use super::*;

#[test]
fn snapshot_rows_are_bounded_into_multirow_statements() {
    let rows = (0..121)
        .map(|index| vals![index, format!("row-{index}")])
        .collect::<Vec<_>>();
    let mut statements = Vec::new();

    extend_multirow_insert(
        &mut statements,
        "INSERT INTO example (id, name)",
        &rows,
        " ON CONFLICT(id) DO NOTHING",
    )
    .unwrap();

    assert_eq!(statements.len(), 3);
    assert_eq!(statements[0].params.len(), 100);
    assert_eq!(statements[1].params.len(), 100);
    assert_eq!(statements[2].params.len(), 42);
    assert!(statements[0].sql.contains("(?1, ?2), (?3, ?4)"));
    assert!(statements[0].sql.ends_with("ON CONFLICT(id) DO NOTHING"));
}

#[test]
fn streaming_snapshot_and_incremental_digests_match_value_serialization() {
    let package: aos_registry_format::manifest::PackageToml = toml::from_str(
        r#"
            [package]
            name = "curl"
            description = "URL transfers"
            license = "MIT"
            maintainer = "aos"
            [[versions]]
            version = "8.5.0"
            [versions.platforms.x86_64-linux]
            store_path = "/nix/store/0123456789abcdef-curl-8.5.0"
            nar_hash = "sha256:aa"
            nar_size = 10
            closure_size = 20
            source_drv = "/nix/store/0123456789abcdef.drv"
            source_nar_hash = "sha256:bb"
        "#,
    )
    .unwrap();
    let artifact = ReleaseSnapshotArtifact {
        package_name: "curl".into(),
        package_version: "8.5.0".into(),
        platform: "x86_64-linux".into(),
        artifact_kind: "output".into(),
        store_path: "/nix/store/0123456789abcdef-curl-8.5.0".into(),
        store_hash: "0123456789abcdef".into(),
    };
    let manifest_digest = json_sha256_hex(&[&artifact]).unwrap();
    let image_delivery = aos_registry_format::manifest::ImageDelivery {
        schema_version: 2,
        release: "1.0.0".into(),
        platform: "x86_64-linux".into(),
        architecture: "x86_64".into(),
        logical_image_id: "server-1.0.0-x86_64".into(),
        logical_disk_sha256: "0".repeat(64),
        filename: "server.qcow2".into(),
        object_key: format!("images/sha256/{}", "1".repeat(64)),
        media_type: "application/x-qemu-disk".into(),
        compression: aos_registry_format::manifest::ImageCompression::None,
        byte_size: 4096,
        sha256: "1".repeat(64),
        compatible_targets: vec![aos_registry_format::manifest::ImageTarget::QemuKvm],
        artifact_contract: aos_registry_format::manifest::ImageArtifactContractReference {
            schema: "aos.image.contract.v1".into(),
            document: aos_registry_format::manifest::ImageArtifactContractDocumentReference {
                filename: "image-info.json".into(),
                object_key: format!("images/sha256/{}", "2".repeat(64)),
                store_path: "/nix/store/0123456789abcdef0123456789abcdef-image-info.json".into(),
                nar_hash: "sha256:cc".into(),
                nar_size: 256,
                media_type: "application/json".into(),
                byte_size: 256,
                sha256: "2".repeat(64),
            },
            artifacts: None,
        },
    };
    let container_release = ContainerReleaseRootSnapshot {
        repository: "app".into(),
        container_name: "aos-server".into(),
        index_digest: format!("sha256:{}", "3".repeat(64)),
        index_media_type: "application/vnd.oci.image.index.v1+json".into(),
        index_size: 512,
        catalog_digest: "4".repeat(64),
        package_name: "curl".into(),
        closure_members: vec![ContainerReleaseClosureMemberSnapshot {
            store_path: "/nix/store/0123456789abcdef0123456789abcdef-curl-8.5.0".into(),
            nar_hash: "sha256:aa".into(),
            nar_size: 10,
            layer_digest: format!("sha256:{}", "5".repeat(64)),
            direct: true,
        }],
        layers: vec![ContainerReleaseLayerSnapshot {
            name: "runtime".into(),
            digest: format!("sha256:{}", "5".repeat(64)),
            diff_id: format!("sha256:{}", "6".repeat(64)),
            compressed_size: 100,
            uncompressed_size: 200,
        }],
        evidence: vec![ContainerReleaseEvidenceSnapshot {
            kind: "sbom".into(),
            digest: format!("sha256:{}", "7".repeat(64)),
            media_type: "application/spdx+json".into(),
            referrer_digest: format!("sha256:{}", "8".repeat(64)),
        }],
        required_descriptors: vec![VerifiedContainerReleaseDescriptor {
            role: ContainerReleaseDescriptorRole::Index,
            digest: format!("sha256:{}", "3".repeat(64)),
            media_type: "application/vnd.oci.image.index.v1+json".into(),
            byte_size: 512,
            surface_object_id: 11,
            object_resource_version: 2,
            placement_id: 3,
            placement_resource_version: 4,
            placement_observation_version: 5,
            observed_inventory_generation: 6,
            observed_at: 1_700_000_001,
            strong_etag: "\"etag-index\"".into(),
        }],
    };
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        public_catalog_commit: Some("c".repeat(64)),
        public_catalog_release: Some("1.0.0".into()),
        name: "demo".into(),
        description: Some("desc".into()),
        readme: Some("readme".into()),
        caches: vec![("https://cache.example".into(), 100)],
        cache_stack: Some("{\"url\":\"https://cache.example\"}".into()),
        roster: vec![("alice".into(), "key".into(), "active".into())],
        packages: vec![package],
        releases: vec![ReleaseRow {
            semver: "1.0.0".into(),
            tag_oid: "a".repeat(64),
            commit_oid: "c".repeat(64),
            signer: Some("alice".into()),
            tagged_at: Some(1_700_000_000),
            pack_present: true,
        }],
        release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
            release_tag: "1.0.0".into(),
            source_commit: "c".repeat(64),
            verified_tag_oid: "a".repeat(64),
            manifest_digest,
            artifacts: vec![artifact],
            container_release: Some(container_release),
        }],
        release_images: vec![ReleaseImageSnapshot {
            release_tag: "1.0.0".into(),
            source_commit: "c".repeat(64),
            verified_tag_oid: "a".repeat(64),
            catalog_digest: "9".repeat(64),
            images: vec![IndexedSystemImage {
                package: "server".into(),
                release: "1.0.0".into(),
                platform: "x86_64-linux".into(),
                format: "qcow2".into(),
                store_path: "/nix/store/0123456789abcdef0123456789abcdef-server.qcow2".into(),
                nar_hash: "sha256:bb".into(),
                nar_size: 4096,
                delivery: image_delivery,
            }],
        }],
        channels: vec![ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.0.0".into()),
            partitions: vec![Some("1.0.0".into()), None],
        }],
        refs_digest: Some("d".repeat(64)),
        ..IndexSnapshot::default()
    };

    let expected_releases = snapshot
        .releases
        .iter()
        .map(|r| {
            serde_json::json!({
                "semver": r.semver,
                "tag_oid": r.tag_oid,
                "commit_oid": r.commit_oid,
                "signer": r.signer,
                "tagged_at": r.tagged_at,
                "pack_present": r.pack_present,
            })
        })
        .collect::<Vec<_>>();
    let expected_release_artifacts = snapshot
        .release_artifact_snapshots
        .iter()
        .map(|r| {
            let container_release_json = r.container_release.as_ref().map(|root| {
                let required_descriptors_json = root
                    .required_descriptors
                    .iter()
                    .map(|descriptor| {
                        serde_json::json!({
                            "role": descriptor.role.as_str(),
                            "digest": descriptor.digest,
                            "media_type": descriptor.media_type,
                            "byte_size": descriptor.byte_size,
                            "surface_object_id": descriptor.surface_object_id,
                            "object_resource_version": descriptor.object_resource_version,
                            "placement_id": descriptor.placement_id,
                            "placement_resource_version": descriptor.placement_resource_version,
                            "placement_observation_version": descriptor.placement_observation_version,
                            "observed_inventory_generation": descriptor.observed_inventory_generation,
                            "observed_at": descriptor.observed_at,
                            "strong_etag": descriptor.strong_etag,
                        })
                    })
                    .collect::<Vec<_>>();
                serde_json::json!({
                    "repository": root.repository,
                    "container_name": root.container_name,
                    "index_digest": root.index_digest,
                    "index_media_type": root.index_media_type,
                    "index_size": root.index_size,
                    "catalog_digest": root.catalog_digest,
                    "package_name": root.package_name,
                    "closure_members": root.closure_members,
                    "layers": root.layers,
                    "evidence": root.evidence,
                    "required_descriptors": required_descriptors_json,
                })
            });
            serde_json::json!({
                "release_tag": r.release_tag,
                "source_commit": r.source_commit,
                "verified_tag_oid": r.verified_tag_oid,
                "manifest_digest": r.manifest_digest,
                "artifacts": r.artifacts,
                "container_release": container_release_json,
            })
        })
        .collect::<Vec<_>>();
    let expected_release_images = snapshot
        .release_images
        .iter()
        .map(|catalog| {
            let images_json = catalog
                .images
                .iter()
                .map(|image| {
                    serde_json::json!({
                        "package": image.package,
                        "release": image.release,
                        "platform": image.platform,
                        "format": image.format,
                        "delivery": image.delivery,
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "release_tag": catalog.release_tag,
                "source_commit": catalog.source_commit,
                "verified_tag_oid": catalog.verified_tag_oid,
                "catalog_digest": catalog.catalog_digest,
                "images": images_json,
            })
        })
        .collect::<Vec<_>>();
    let expected_channels = snapshot
        .channels
        .iter()
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "frontier": c.frontier,
                "partitions": c.partitions,
            })
        })
        .collect::<Vec<_>>();

    let expected_snapshot_digest = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&serde_json::json!({
            "public_catalog_commit": snapshot.public_catalog_commit,
            "public_catalog_release": snapshot.public_catalog_release,
            "commit": snapshot.commit,
            "name": snapshot.name,
            "description": snapshot.description,
            "readme": snapshot.readme,
            "caches": snapshot.caches,
            "cache_stack": snapshot.cache_stack,
            "roster": snapshot.roster,
            "packages": format!("{:?}", snapshot.packages),
            "releases": expected_releases,
            "release_artifacts": expected_release_artifacts,
            "release_images": expected_release_images,
            "channels": expected_channels,
            "refs_digest": snapshot.refs_digest,
        }))
        .unwrap(),
    ));
    assert_eq!(
        index_snapshot_digest(&snapshot).unwrap(),
        expected_snapshot_digest
    );

    let expected_incremental = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&serde_json::json!({
            "previous": "prev-digest",
            "channels": snapshot.channels.iter().map(|c| serde_json::json!({
                "name": c.name,
                "frontier": c.frontier,
                "partitions": c.partitions,
            })).collect::<Vec<_>>(),
        }))
        .unwrap(),
    ));
    assert_eq!(
        incremental_index_digest("prev-digest", &snapshot.channels).unwrap(),
        expected_incremental
    );
}

#[tokio::test]
async fn count_packages_tracks_empty_multi_version_and_isolated_registries() {
    let db = Database::open_in_memory().await.unwrap();
    let reg_a = db.register_registry("count-a", &[], false).await.unwrap();
    let reg_b = db.register_registry("count-b", &[], false).await.unwrap();

    assert_eq!(db.count_packages(reg_a).await.unwrap(), 0);
    assert_eq!(db.count_packages(reg_b).await.unwrap(), 0);

    let pkg_multi: aos_registry_format::manifest::PackageToml = toml::from_str(
        r#"
            [package]
            name = "curl"
            description = "URL transfers"
            license = "MIT"
            maintainer = "aos"
            [[versions]]
            version = "8.4.0"
            [versions.platforms.x86_64-linux]
            store_path = "/nix/store/00000000000000000000000000000001-curl-8.4.0"
            nar_hash = "sha256:aa"
            nar_size = 10
            closure_size = 20
            source_drv = ""
            source_nar_hash = ""
            [[versions]]
            version = "8.5.0"
            [versions.platforms.x86_64-linux]
            store_path = "/nix/store/00000000000000000000000000000002-curl-8.5.0"
            nar_hash = "sha256:bb"
            nar_size = 10
            closure_size = 20
            source_drv = ""
            source_nar_hash = ""
            [versions.platforms.aarch64-linux]
            store_path = "/nix/store/00000000000000000000000000000003-curl-8.5.0"
            nar_hash = "sha256:cc"
            nar_size = 10
            closure_size = 20
            source_drv = ""
            source_nar_hash = ""
        "#,
    )
    .unwrap();
    let pkg_second: aos_registry_format::manifest::PackageToml = toml::from_str(
        r#"
            [package]
            name = "zlib"
            description = "Compression"
            license = "Zlib"
            maintainer = "aos"
            [[versions]]
            version = "1.3.1"
            [versions.platforms.x86_64-linux]
            store_path = "/nix/store/00000000000000000000000000000004-zlib-1.3.1"
            nar_hash = "sha256:dd"
            nar_size = 10
            closure_size = 20
            source_drv = ""
            source_nar_hash = ""
        "#,
    )
    .unwrap();
    let snapshot_a = IndexSnapshot {
        commit: "a".repeat(64),
        name: "Count A".into(),
        packages: vec![pkg_multi, pkg_second.clone()],
        ..IndexSnapshot::default()
    };
    let snapshot_b = IndexSnapshot {
        commit: "b".repeat(64),
        name: "Count B".into(),
        packages: vec![pkg_second],
        ..IndexSnapshot::default()
    };
    db.apply_snapshot(reg_a, &snapshot_a).await.unwrap();
    db.apply_snapshot(reg_b, &snapshot_b).await.unwrap();

    assert_eq!(db.count_packages(reg_a).await.unwrap(), 2);
    assert_eq!(
        db.count_packages(reg_a).await.unwrap(),
        db.list_packages(reg_a).await.unwrap().len()
    );
    assert_eq!(db.count_packages(reg_b).await.unwrap(), 1);
    assert_eq!(
        db.count_packages(reg_b).await.unwrap(),
        db.list_packages(reg_b).await.unwrap().len()
    );
}

#[tokio::test]
async fn instance_registry_slugs_cannot_collide_with_stable_ids() {
    let db = Database::open_in_memory().await.unwrap();
    let error = db
        .register_registry("registry:0123456789abcdef0123456789abcdef", &[], false)
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("invalid instance registry slug"));
}

#[tokio::test]
async fn snapshot_replace_is_idempotent() {
    let db = Database::open_in_memory().await.unwrap();
    let id = db.register_registry("demo", &[], false).await.unwrap();
    let package: aos_registry_format::manifest::PackageToml = toml::from_str(
        r#"
            [package]
            name = "curl"
            description = "URL transfers"
            license = "MIT"
            maintainer = "aos"
            [[versions]]
            version = "8.5.0"
            [versions.platforms.x86_64-linux]
            store_path = "/var/lib/store/abc-curl-8.5.0"
            nar_hash = "sha256:aa"
            nar_size = 10
            closure_size = 20
            source_drv = "/var/lib/store/abc.drv"
            source_nar_hash = "sha256:bb"

            [versions.platforms.x86_64-linux.named_outputs]
            dev = { store_path = "/nix/store/dddddddddddddddddddddddddddddddd-curl-dev" }

            "#,
    )
    .unwrap();
    let artifacts = vec![ReleaseSnapshotArtifact {
        package_name: "curl".into(),
        package_version: "8.5.0".into(),
        platform: "x86_64-linux".into(),
        artifact_kind: "output".into(),
        store_path: "/var/lib/store/abc-curl-8.5.0".into(),
        store_hash: "abc".into(),
    }];
    let manifest_digest = hex::encode(sha2::Sha256::digest(
        serde_json::to_vec(&artifacts).unwrap(),
    ));
    let mut snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        public_catalog_commit: Some("c".repeat(64)),
        public_catalog_release: Some("1.0.0".into()),
        name: "demo".into(),
        description: None,
        readme: None,
        support: None,
        caches: vec![
            ("https://cache.example".into(), 40),
            ("https://primary-cache.example".into(), 100),
        ],
        roster: vec![("alice".into(), "demo:Ed25519:AA".into(), "active".into())],
        packages: vec![package],
        releases: vec![ReleaseRow {
            semver: "1.0.0".into(),
            tag_oid: "a".repeat(64),
            commit_oid: "c".repeat(64),
            signer: None,
            tagged_at: Some(1),
            pack_present: true,
        }],
        release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
            release_tag: "1.0.0".into(),
            source_commit: "c".repeat(64),
            verified_tag_oid: "a".repeat(64),
            manifest_digest,
            artifacts,
            container_release: None,
        }],
        channels: vec![ChannelSummary {
            name: "stable".into(),
            frontier: Some("1.0.0".into()),
            partitions: vec![Some("1.0.0".into()); 256],
        }],
        ..IndexSnapshot::default()
    };
    db.apply_snapshot(id, &snapshot).await.unwrap();
    let before = db.list_retention_release_snapshots(id).await.unwrap();

    let mut conflicting_snapshot = snapshot.clone();
    conflicting_snapshot.release_artifact_snapshots[0].manifest_digest = "f".repeat(64);
    assert!(db.apply_snapshot(id, &conflicting_snapshot).await.is_err());
    db.backend
        .execute(
            "INSERT INTO registry_catalog_artifacts
                     (registry_id, source_revision, package_name, package_version,
                      platform, artifact_kind, store_path, store_hash, metadata_digest)
                     VALUES (?1, ?2, 'stale', '1.0', 'x86_64-linux', 'output',
                             '/nix/store/stale-output', 'stale', 'stale')",
            &vals![id, "0".repeat(64)],
        )
        .await
        .unwrap();
    let current_artifacts = db
        .list_current_catalog_retention_artifacts(id)
        .await
        .unwrap();
    assert_eq!(current_artifacts.len(), 3);
    assert!(
        current_artifacts
            .iter()
            .all(|artifact| artifact.package_name == "curl")
    );
    assert!(current_artifacts.iter().any(|artifact| {
        artifact.artifact_kind == "output"
            && artifact.store_path == "/nix/store/dddddddddddddddddddddddddddddddd-curl-dev"
    }));
    assert_eq!(
        db.list_complete_package_snapshots(id).await.unwrap(),
        [("1.0.0".to_string(), "c".repeat(64))]
    );
    assert!(
        db.list_complete_package_snapshots(id + 1000)
            .await
            .unwrap()
            .is_empty()
    );
    // A moved tag cannot select a complete snapshot of its predecessor.
    db.backend
        .execute(
            "UPDATE releases SET commit_oid = ?1 WHERE registry_id = ?2",
            &vals!["d".repeat(64), id],
        )
        .await
        .unwrap();
    assert!(
        db.list_complete_package_snapshots(id)
            .await
            .unwrap()
            .is_empty()
    );
    db.backend
        .execute(
            "UPDATE releases SET commit_oid = ?1 WHERE registry_id = ?2",
            &vals!["c".repeat(64), id],
        )
        .await
        .unwrap();
    let release_packages = db.list_packages_at_release(id, "1.0.0").await.unwrap();
    assert_eq!(release_packages.len(), 1);
    assert_eq!(release_packages[0].name, "curl");
    assert_eq!(release_packages[0].latest_version.as_deref(), Some("8.5.0"));
    assert_eq!(release_packages[0].platforms, ["x86_64-linux"]);
    assert_eq!(
        db.list_release_package_counts(id).await.unwrap(),
        [("1.0.0".to_string(), 1)]
    );
    assert_eq!(
        db.list_packages_at_release(id, &"c".repeat(64))
            .await
            .unwrap()
            .len(),
        1
    );

    db.apply_snapshot(id, &snapshot).await.unwrap();
    let after = db.list_retention_release_snapshots(id).await.unwrap();
    assert_eq!(before[0].snapshot_id, after[0].snapshot_id);
    assert_eq!(db.list_packages(id).await.unwrap().len(), 1);
    assert_eq!(db.list_channels(id).await.unwrap().len(), 1);

    snapshot.channels.clear();
    db.apply_snapshot(id, &snapshot).await.unwrap();
    assert!(db.list_channels(id).await.unwrap().is_empty());
    assert_eq!(
        db.list_retention_release_snapshots(id).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn snapshot_materializes_only_the_exact_signed_container_root() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("container-release-root", "Container Release Root")
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "containers", "public", &[], false)
        .await
        .unwrap();
    let binding_id = create_test_binding(&db, org_id, "container-root", "containers").await;
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".to_string(),
            binding_id,
            prefix: "containers".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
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
    let digest = format!("sha256:{}", "a".repeat(64));
    let object = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::Registry(registry_id),
            object_key: format!("oci/blobs/sha256/{}", "a".repeat(64)),
            content_hash: Some("a".repeat(64)),
            size: Some(512),
            object_kind: "immutable".to_string(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO oci_repositories
                       (id, registry_id, name, visibility, lifecycle_state,
                        resource_version, created_at, updated_at)
                     VALUES (42001, ?1, 'aos', 'inherit', 'active', 1, 1, 1)",
                vals![registry_id].to_vec(),
            ),
            Statement::new(
                "INSERT INTO oci_blobs
                       (registry_id, digest, byte_size, media_type,
                        surface_object_id, quota_bytes, lifecycle_state,
                        created_at, updated_at)
                     VALUES (?1, ?2, 512,
                       'application/vnd.oci.image.index.v1+json', ?3, 512,
                       'active', 1, 1)",
                vals![registry_id, digest, object.id].to_vec(),
            ),
            Statement::new(
                "INSERT INTO oci_repository_objects
                       (repository_id, registry_id, digest, object_kind,
                        media_type, linked_at)
                     VALUES (42001, ?1, ?2, 'manifest',
                       'application/vnd.oci.image.index.v1+json', 1)",
                vals![registry_id, digest].to_vec(),
            ),
            Statement::new(
                "INSERT INTO oci_manifests
                       (registry_id, digest, media_type, byte_size,
                        schema_version, artifact_type, subject_digest,
                        config_digest, annotations_json, descriptor_count,
                        created_at)
                     VALUES (?1, ?2,
                       'application/vnd.oci.image.index.v1+json', 512, 2,
                       NULL, NULL, NULL, '{}', 0, 1)",
                vals![registry_id, digest].to_vec(),
            ),
            Statement::new(
                "INSERT INTO object_placements
                       (surface_object_id, cache_id, registry_id, placement_id,
                        state, observed_hash, observed_size, etag,
                        observed_inventory_generation, observed_at,
                        catalog_object_resource_version)
                     VALUES (?1, NULL, ?2, ?3, 'present', ?4, 512,
                             'fixture-etag', 1, 1, ?5)",
                vals![
                    object.id,
                    registry_id,
                    placement.id,
                    "a".repeat(64),
                    object.resource_version
                ]
                .to_vec(),
            ),
        ])
        .await
        .unwrap();

    let placement_observation_version = placement.observation_version.unwrap();
    let mut required_descriptors = vec![VerifiedContainerReleaseDescriptor {
        role: ContainerReleaseDescriptorRole::Index,
        digest: digest.clone(),
        media_type: "application/vnd.oci.image.index.v1+json".to_string(),
        byte_size: 512,
        surface_object_id: object.id,
        object_resource_version: object.resource_version,
        placement_id: placement.id,
        placement_resource_version: placement.resource_version,
        placement_observation_version,
        observed_inventory_generation: 1,
        observed_at: 1,
        strong_etag: "fixture-etag".to_string(),
    }];
    let required_roles = [
        ContainerReleaseDescriptorRole::PlatformManifest,
        ContainerReleaseDescriptorRole::NixClosure,
        ContainerReleaseDescriptorRole::Abilities,
        ContainerReleaseDescriptorRole::Sbom,
        ContainerReleaseDescriptorRole::Source,
        ContainerReleaseDescriptorRole::License,
        ContainerReleaseDescriptorRole::Provenance,
        ContainerReleaseDescriptorRole::Deployment,
        ContainerReleaseDescriptorRole::Signature,
    ];
    for (ordinal, role) in required_roles.into_iter().enumerate() {
        let encoded = format!("{:064x}", ordinal + 11);
        let descriptor_digest = format!("sha256:{encoded}");
        let byte_size = 513 + i64::try_from(ordinal).unwrap();
        let descriptor_object = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: format!("oci/blobs/sha256/{encoded}"),
                content_hash: Some(encoded.clone()),
                size: Some(byte_size),
                object_kind: "immutable".to_string(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        db.backend
            .batch(&[
                Statement::new(
                    "INSERT INTO oci_blobs
                           (registry_id, digest, byte_size, media_type,
                            surface_object_id, quota_bytes, lifecycle_state,
                            created_at, updated_at)
                         VALUES (?1, ?2, ?3,
                           'application/vnd.oci.image.manifest.v1+json', ?4, ?3,
                           'active', 1, 1)",
                    vals![
                        registry_id,
                        descriptor_digest,
                        byte_size,
                        descriptor_object.id
                    ]
                    .to_vec(),
                ),
                Statement::new(
                    "INSERT INTO oci_repository_objects
                           (repository_id, registry_id, digest, object_kind,
                            media_type, linked_at)
                         VALUES (42001, ?1, ?2, 'manifest',
                           'application/vnd.oci.image.manifest.v1+json', 1)",
                    vals![registry_id, descriptor_digest].to_vec(),
                ),
                Statement::new(
                    "INSERT INTO oci_manifests
                           (registry_id, digest, media_type, byte_size,
                            schema_version, artifact_type, subject_digest,
                            config_digest, annotations_json, descriptor_count,
                            created_at)
                         VALUES (?1, ?2,
                           'application/vnd.oci.image.manifest.v1+json', ?3, 2,
                           NULL, NULL, NULL, '{}', 0, 1)",
                    vals![registry_id, descriptor_digest, byte_size].to_vec(),
                ),
                Statement::new(
                    "INSERT INTO object_placements
                           (surface_object_id, cache_id, registry_id, placement_id,
                            state, observed_hash, observed_size, etag,
                            observed_inventory_generation, observed_at,
                            catalog_object_resource_version)
                         VALUES (?1, NULL, ?2, ?3, 'present', ?4, ?5,
                                 ?6, 1, 1, ?7)",
                    vals![
                        descriptor_object.id,
                        registry_id,
                        placement.id,
                        encoded,
                        byte_size,
                        format!("fixture-etag-{ordinal}"),
                        descriptor_object.resource_version
                    ]
                    .to_vec(),
                ),
            ])
            .await
            .unwrap();
        required_descriptors.push(VerifiedContainerReleaseDescriptor {
            role,
            digest: descriptor_digest,
            media_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
            byte_size: u64::try_from(byte_size).unwrap(),
            surface_object_id: descriptor_object.id,
            object_resource_version: descriptor_object.resource_version,
            placement_id: placement.id,
            placement_resource_version: placement.resource_version,
            placement_observation_version,
            observed_inventory_generation: 1,
            observed_at: 1,
            strong_etag: format!("fixture-etag-{ordinal}"),
        });
    }

    let closure_layer_digest = required_descriptors[1].digest.clone();
    let evidence_kinds = [
        "closure",
        "abilities",
        "sbom",
        "source",
        "license",
        "provenance",
        "deployment",
        "signature",
    ];
    let evidence = evidence_kinds
        .iter()
        .zip(&required_descriptors[2..])
        .map(|(kind, descriptor)| ContainerReleaseEvidenceSnapshot {
            kind: (*kind).to_string(),
            digest: descriptor.digest.clone(),
            media_type: "application/vnd.aos.nix-closure.v1+json".to_string(),
            referrer_digest: descriptor.digest.clone(),
        })
        .collect::<Vec<_>>();
    let artifacts = Vec::<ReleaseSnapshotArtifact>::new();
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        name: "container-release-root".to_string(),
        releases: vec![ReleaseRow {
            semver: "1.0.0".to_string(),
            tag_oid: "b".repeat(64),
            commit_oid: "c".repeat(64),
            signer: Some("fixture-key".to_string()),
            tagged_at: Some(1),
            pack_present: true,
        }],
        release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
            release_tag: "1.0.0".to_string(),
            source_commit: "c".repeat(64),
            verified_tag_oid: "b".repeat(64),
            manifest_digest: hex::encode(sha2::Sha256::digest(
                serde_json::to_vec(&artifacts).unwrap(),
            )),
            artifacts,
            container_release: Some(ContainerReleaseRootSnapshot {
                repository: "aos".to_string(),
                container_name: "aos".to_string(),
                index_digest: digest.clone(),
                index_media_type: "application/vnd.oci.image.index.v1+json".to_string(),
                index_size: 512,
                catalog_digest: "d".repeat(64),
                package_name: "aos".to_string(),
                closure_members: vec![ContainerReleaseClosureMemberSnapshot {
                    store_path: "/nix/store/fixture-aos".to_string(),
                    nar_hash: "sha256:fixture".to_string(),
                    nar_size: 123,
                    layer_digest: closure_layer_digest,
                    direct: true,
                }],
                layers: Vec::new(),
                evidence,
                required_descriptors,
            }),
        }],
        ..IndexSnapshot::default()
    };
    let mut changed_observation = snapshot.clone();
    changed_observation.release_artifact_snapshots[0]
        .container_release
        .as_mut()
        .unwrap()
        .required_descriptors[0]
        .observed_inventory_generation += 1;
    assert_ne!(
        index_snapshot_digest(&snapshot).unwrap(),
        index_snapshot_digest(&changed_observation).unwrap(),
        "the index digest must bind exact signed-root placement evidence"
    );
    db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
        .await
        .unwrap();
    assert!(db.has_container_release_catalog(registry_id).await.unwrap());

    let root = db
        .backend
        .query_opt(
            "SELECT release_id, release_tag, repository_id, container_name,
                        index_digest, source_commit, verified_tag_oid,
                        catalog_digest
                 FROM oci_release_roots WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap();
    let release_id: i64 = db
        .backend
        .query_opt(
            "SELECT id FROM releases WHERE registry_id = ?1 AND semver = '1.0.0'",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(root.get::<i64>(0).unwrap(), release_id);
    assert_eq!(root.get::<String>(1).unwrap(), "1.0.0");
    assert_eq!(root.get::<i64>(2).unwrap(), 42001);
    assert_eq!(root.get::<String>(3).unwrap(), "aos");
    assert_eq!(root.get::<String>(4).unwrap(), digest);
    assert_eq!(root.get::<String>(5).unwrap(), "c".repeat(64));
    assert_eq!(root.get::<String>(6).unwrap(), "b".repeat(64));
    assert_eq!(root.get::<String>(7).unwrap(), "d".repeat(64));
    let provenance = db
        .oci_admin_release_provenance(
            registry_id,
            &aos_oci_types::RepositoryName::parse("aos").unwrap(),
            aos_oci_types::Sha256Digest::parse(&digest).unwrap(),
            "1.0.0",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(provenance.package, "aos");
    assert_eq!(provenance.closure_members.len(), 1);
    assert_eq!(provenance.evidence.len(), 8);
    assert!(
        provenance
            .evidence
            .iter()
            .all(|evidence| evidence.verification == "verified")
    );

    let epoch_before_shared_root: i64 = db
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let mut shared_root = snapshot.clone();
    shared_root.releases.push(ReleaseRow {
        semver: "2.0.0".to_string(),
        tag_oid: "f".repeat(64),
        commit_oid: "c".repeat(64),
        signer: Some("fixture-key".to_string()),
        tagged_at: Some(2),
        pack_present: true,
    });
    let mut second_release = shared_root.release_artifact_snapshots[0].clone();
    second_release.release_tag = "2.0.0".to_string();
    second_release.verified_tag_oid = "f".repeat(64);
    shared_root.release_artifact_snapshots.push(second_release);
    db.apply_snapshot_from_placement(registry_id, &shared_root, Some(placement.id))
        .await
        .unwrap();
    let all_provenance = db
        .list_oci_admin_release_provenance(
            registry_id,
            &aos_oci_types::RepositoryName::parse("aos").unwrap(),
            aos_oci_types::Sha256Digest::parse(&digest).unwrap(),
            10,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        all_provenance
            .items
            .iter()
            .map(|record| record.release.as_str())
            .collect::<Vec<_>>(),
        vec!["1.0.0", "2.0.0"]
    );
    assert_eq!(all_provenance.items[1].closure_members.len(), 1);
    assert_eq!(all_provenance.items[1].evidence.len(), 8);
    let epoch_after_shared_root: i64 = db
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(epoch_after_shared_root, epoch_before_shared_root + 1);

    async fn mutation_epoch(db: &Database, registry_id: i64) -> i64 {
        db.backend
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap()
    }

    // Dropping the second release changes the projection again.
    db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
        .await
        .unwrap();
    let epoch_after_revert = mutation_epoch(&db, registry_id).await;
    assert_eq!(epoch_after_revert, epoch_after_shared_root + 1);

    // Every container-release projection rewrite is a catalog-affecting OCI
    // writer and unconditionally advances mutation_epoch (OCI-2).
    db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
        .await
        .unwrap();
    assert_eq!(
        mutation_epoch(&db, registry_id).await,
        epoch_after_revert + 1
    );
    assert!(db.has_container_release_catalog(registry_id).await.unwrap());

    db.backend
        .execute(
            "UPDATE object_placements SET state = 'missing'
                 WHERE surface_object_id = ?1 AND placement_id = ?2",
            &vals![object.id, placement.id],
        )
        .await
        .unwrap();
    assert!(
        db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
            .await
            .is_err()
    );
    db.backend
        .execute(
            "UPDATE object_placements SET state = 'present'
                 WHERE surface_object_id = ?1 AND placement_id = ?2",
            &vals![object.id, placement.id],
        )
        .await
        .unwrap();

    let platform_object_id = snapshot.release_artifact_snapshots[0]
        .container_release
        .as_ref()
        .unwrap()
        .required_descriptors[1]
        .surface_object_id;
    db.backend
        .execute(
            "UPDATE object_placements
                 SET observed_inventory_generation = 2
                 WHERE surface_object_id = ?1 AND placement_id = ?2",
            &vals![platform_object_id, placement.id],
        )
        .await
        .unwrap();
    assert!(
        db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
            .await
            .is_err()
    );
    let retained_after_object_interleaving: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_release_roots
                 WHERE registry_id = ?1 AND index_digest = ?2",
            &vals![registry_id, digest],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(retained_after_object_interleaving, 1);
    db.backend
        .execute(
            "UPDATE object_placements
                 SET observed_inventory_generation = 1
                 WHERE surface_object_id = ?1 AND placement_id = ?2",
            &vals![platform_object_id, placement.id],
        )
        .await
        .unwrap();

    let mut mismatched = snapshot.clone();
    mismatched.release_artifact_snapshots[0]
        .container_release
        .as_mut()
        .unwrap()
        .index_size += 1;
    assert!(
        db.apply_snapshot_from_placement(registry_id, &mismatched, Some(placement.id))
            .await
            .is_err()
    );
    let retained: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_release_roots
                 WHERE registry_id = ?1 AND index_digest = ?2",
            &vals![registry_id, digest],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(retained, 1);

    db.observe_surface_placement(placement.id, "ready", "complete", 2)
        .await
        .unwrap();
    assert!(
        db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
            .await
            .is_err()
    );
    let retained_after_placement_interleaving: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_release_roots
                 WHERE registry_id = ?1 AND index_digest = ?2",
            &vals![registry_id, digest],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(retained_after_placement_interleaving, 1);
}

#[tokio::test]
async fn git_changeset_records_ref_and_commit() {
    let db = Database::open_in_memory().await.unwrap();
    db.create_git_changeset(
        "ch-1",
        "user",
        Some(7),
        "alice@acme.com",
        "instance",
        Some("edit registry.toml"),
        "refs/hub/changes/ch-1",
        "abc123",
        None,
        None,
    )
    .await
    .unwrap();
    let cs = db.changeset("ch-1").await.unwrap().unwrap();
    assert_eq!(cs.status, "draft");
    assert_eq!(cs.git_ref.as_deref(), Some("refs/hub/changes/ch-1"));
    assert_eq!(cs.git_commit.as_deref(), Some("abc123"));
    // A plain change-set leaves both columns NULL.
    db.create_changeset("ch-2", "user", Some(7), "alice@acme.com", "instance", None)
        .await
        .unwrap();
    let plain = db.changeset("ch-2").await.unwrap().unwrap();
    assert!(plain.git_ref.is_none());
    assert!(plain.git_commit.is_none());
}

#[tokio::test]
async fn managed_registry_canonical_slug_and_scope_lookup() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    db.create_project(org, "infra", "Infrastructure")
        .await
        .unwrap();
    db.create_project(org, "infra/prod", "Production")
        .await
        .unwrap();

    // With a project path.
    let cdn = db
        .create_managed_registry(org, "infra/prod", "cdn", "public", &[], true)
        .await
        .unwrap();
    let record = db
        .registry_by_slug("acme/infra/prod/cdn")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.id, cdn);
    assert_eq!(record.org_id, Some(org));
    assert_eq!(record.project_path, "infra/prod");
    assert_eq!(record.visibility, "public");
    // registry_by_scope builds the same canonical slug.
    assert_eq!(
        db.registry_by_scope("acme", "infra/prod", "cdn")
            .await
            .unwrap()
            .unwrap()
            .id,
        cdn
    );
    // project_path normalization: leading/trailing slashes collapse.
    assert_eq!(
        db.registry_by_scope("acme", "/infra/prod/", "cdn")
            .await
            .unwrap()
            .unwrap()
            .id,
        cdn
    );

    // Org-root registry (empty project path) -> "acme/web".
    let web = db
        .create_managed_registry(org, "", "web", "internal", &[], true)
        .await
        .unwrap();
    assert_eq!(
        db.registry_by_slug("acme/web").await.unwrap().unwrap().id,
        web
    );
    assert_eq!(
        db.registry_by_scope("acme", "", "web")
            .await
            .unwrap()
            .unwrap()
            .id,
        web
    );

    // Duplicate canonical path is rejected.
    assert!(
        db.create_managed_registry(org, "infra/prod", "cdn", "public", &[], true)
            .await
            .is_err()
    );

    // A flat phase-1 slug coexists and resolves by its bare slug.
    db.register_registry("legacy", &[], false).await.unwrap();
    assert!(db.registry_by_slug("legacy").await.unwrap().is_some());
    assert!(
        db.registry_by_scope("acme", "", "legacy")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn registry_crawl_policy_and_llms_defaults_and_round_trip() {
    use aos_hub_model::crawl::CrawlPolicy;
    let db = Database::open_in_memory().await.unwrap();
    db.register_registry("demo", &[], false).await.unwrap();

    // The new columns default permissively / null on an existing registry.
    let reg = db.registry_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(reg.crawl_policy, "allow_all");
    assert_eq!(reg.llms_txt_body, None);

    // Registry configuration round-trips through the exact-version atomic path.
    let change_id = uuid::Uuid::new_v4().to_string();
    assert!(
        db.apply_registry_configuration_change(
            reg.id,
            reg.resource_version,
            &reg.visibility,
            CrawlPolicy::DenyAll.as_str(),
            Some("# custom\n"),
            &reg.trust_keys,
            &change_id,
            "system",
            None,
            "test",
        )
        .await
        .unwrap()
    );
    let reg = db.registry_by_slug("demo").await.unwrap().unwrap();
    assert_eq!(reg.crawl_policy, "deny_all");
    assert_eq!(reg.llms_txt_body, Some("# custom\n".to_string()));
    let clear_id = uuid::Uuid::new_v4().to_string();
    assert!(
        db.apply_registry_configuration_change(
            reg.id,
            reg.resource_version,
            &reg.visibility,
            &reg.crawl_policy,
            None,
            &reg.trust_keys,
            &clear_id,
            "system",
            None,
            "test",
        )
        .await
        .unwrap()
    );
    assert_eq!(
        db.registry_by_slug("demo")
            .await
            .unwrap()
            .unwrap()
            .llms_txt_body,
        None
    );
}

#[tokio::test]
async fn stale_index_failure_cannot_replace_a_newer_success() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("index-failure-generation", &[], false)
        .await
        .unwrap();
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        public_catalog_commit: None,
        public_catalog_release: None,
        name: "generation guard".into(),
        description: None,
        readme: None,
        support: None,
        caches: Vec::new(),
        cache_stack: None,
        roster: Vec::new(),
        roster_version: None,
        packages: Vec::new(),
        releases: Vec::new(),
        release_artifact_snapshots: Vec::new(),
        release_images: Vec::new(),
        channels: Vec::new(),
        refs_digest: Some("d".repeat(64)),
    };

    db.apply_snapshot(registry_id, &snapshot).await.unwrap();
    let fresh = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(fresh.state, "fresh");
    assert_eq!(fresh.generation, 1);

    db.mark_index_failed_if_generation(registry_id, 0, "late failure")
        .await
        .unwrap();
    let retained = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(retained.state, "fresh");
    assert_eq!(retained.generation, 1);
    assert!(retained.error.is_none());

    db.mark_index_failed_if_generation(registry_id, 1, "current failure")
        .await
        .unwrap();
    let failed = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(failed.state, "failed");
    assert_eq!(failed.error.as_deref(), Some("current failure"));
    assert_eq!(failed.generation, 1);
}

#[tokio::test]
async fn apply_snapshot_advances_linked_cache_gc_epoch() {
    let db = crate::db::fixtures::cache_gc::deletion_fixture().await;
    let org_id = db.create_org("cache13-org", "Cache13 Org").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "cache13-reg", "public", &[], false)
        .await
        .unwrap();

    // Subscribe cache 1 (seeded with cache_gc_state by deletion_fixture) to this registry.
    db.backend
        .execute(
            "INSERT INTO cache_retention_subscriptions
               (cache_id, registry_id, selector_json, selector_digest, removal_grace_secs,
                enabled, refresh_state, created_at, updated_at)
             VALUES (1, ?1, '{}', 'sel-digest', 0, 1, 'stale', 1, 1)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    let before = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    let snapshot = IndexSnapshot {
        commit: "e".repeat(64),
        public_catalog_commit: None,
        public_catalog_release: None,
        name: "cache13".into(),
        description: None,
        readme: None,
        support: None,
        caches: Vec::new(),
        cache_stack: None,
        roster: Vec::new(),
        roster_version: None,
        packages: Vec::new(),
        releases: Vec::new(),
        release_artifact_snapshots: Vec::new(),
        release_images: Vec::new(),
        channels: Vec::new(),
        refs_digest: Some("f".repeat(64)),
    };

    db.apply_snapshot(registry_id, &snapshot).await.unwrap();

    let after = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(
        after.epoch,
        before.epoch + 1,
        "registry index advance must bump linked cache_gc_state.epoch"
    );
    assert_eq!(
        after.root_generation,
        before.root_generation + 1,
        "registry index advance must bump linked cache_gc_state.root_generation"
    );
}

#[tokio::test]
async fn apply_snapshot_generation_cas_blocks_slow_indexer_overwrite() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db.register_registry("index-cas", &[], false).await.unwrap();
    let gen0 = db
        .index_status(registry_id)
        .await
        .unwrap()
        .unwrap()
        .generation;

    let first = IndexSnapshot {
        commit: "1".repeat(40),
        name: "index-cas".into(),
        ..Default::default()
    };
    db.apply_snapshot_from_placement_at_generation(registry_id, &first, None, Some(gen0))
        .await
        .unwrap();
    let gen1 = db
        .index_status(registry_id)
        .await
        .unwrap()
        .unwrap()
        .generation;
    assert_eq!(gen1, gen0 + 1);

    // PUB-I1: a slow indexer presenting the stale pre-fetch generation `gen0`
    // must be rejected without overwriting `first`.
    let stale = IndexSnapshot {
        commit: "0".repeat(40),
        name: "stale-overwrite".into(),
        ..Default::default()
    };
    assert!(
        db.apply_snapshot_from_placement_at_generation(registry_id, &stale, None, Some(gen0))
            .await
            .is_err()
    );
    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(status.generation, gen1);
    assert_eq!(
        status.last_indexed_commit.as_deref(),
        Some("1".repeat(40).as_str())
    );
}

#[tokio::test]
async fn key_roster_replacement_enforces_version_floor_and_revocation_monotonicity() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("roster-floor", &[], false)
        .await
        .unwrap();

    let v2 = IndexSnapshot {
        commit: "2".repeat(40),
        name: "roster-floor".into(),
        roster: vec![
            ("key-a".into(), "a:Ed25519:AA".into(), "active".into()),
            ("key-old".into(), String::new(), "revoked".into()),
        ],
        ..Default::default()
    };
    db.apply_snapshot_from_placement_with_roster_version(registry_id, &v2, None, 2)
        .await
        .unwrap();
    assert_eq!(
        db.key_roster_version_floor(registry_id).await.unwrap(),
        Some(2)
    );

    // PUB-I2: older roster version (1 < 2) must be rejected.
    let v1 = IndexSnapshot {
        commit: "1".repeat(40),
        name: "roster-floor".into(),
        roster: vec![
            ("key-a".into(), "a:Ed25519:AA".into(), "active".into()),
            ("key-old".into(), String::new(), "revoked".into()),
        ],
        ..Default::default()
    };
    assert!(
        db.apply_snapshot_from_placement_with_roster_version(registry_id, &v1, None, 1)
            .await
            .is_err()
    );

    // Unversioned snapshot cannot roll back a recorded roster floor.
    assert!(db.apply_snapshot(registry_id, &v1).await.is_err());

    // Newer version that un-revokes `key-old` must also be rejected.
    let v3_unrevoke = IndexSnapshot {
        commit: "3".repeat(40),
        name: "roster-floor".into(),
        roster: vec![
            ("key-a".into(), "a:Ed25519:AA".into(), "active".into()),
            ("key-old".into(), "old:Ed25519:BB".into(), "active".into()),
        ],
        ..Default::default()
    };
    assert!(
        db.apply_snapshot_from_placement_with_roster_version(registry_id, &v3_unrevoke, None, 3)
            .await
            .is_err()
    );

    // Monotonic advance preserving revocation succeeds.
    let v3_valid = IndexSnapshot {
        commit: "3".repeat(40),
        name: "roster-floor".into(),
        roster: vec![
            ("key-a".into(), "a:Ed25519:AA".into(), "active".into()),
            ("key-b".into(), "b:Ed25519:CC".into(), "active".into()),
            ("key-old".into(), String::new(), "revoked".into()),
        ],
        ..Default::default()
    };
    db.apply_snapshot_from_placement_with_roster_version(registry_id, &v3_valid, None, 3)
        .await
        .unwrap();
    assert_eq!(
        db.key_roster_version_floor(registry_id).await.unwrap(),
        Some(3)
    );
}

#[tokio::test]
async fn prune_abandoned_staged_releases_guards_state_and_updated_at_at_delete_time() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("prune-stage-toctou", &[], false)
        .await
        .unwrap();
    let cutoff = 1_000_i64;
    for stage_id in ["stage-releasing", "stage-touched", "stage-abandoned"] {
        db.backend
            .execute(
                "INSERT INTO staged_releases
                   (registry_id, stage_id, current_revision, release_id, source_branch,
                    source_commit, inventory_digest, object_count, total_bytes,
                    state, created_at, updated_at)
                 VALUES (?1, ?2, 1, '1.0.0', 'main', 'commit-a', 'inv-a', 1, 10, 'draft', 500, 500)",
                &vals![registry_id, stage_id],
            )
            .await
            .unwrap();
    }

    // Simulate the TOCTOU window between candidate selection and deletion:
    // `stage-releasing` transitions to `releasing` and `stage-touched` gets a
    // newer `updated_at > cutoff`.
    let candidates = vec![
        (registry_id, "stage-releasing".to_string()),
        (registry_id, "stage-touched".to_string()),
        (registry_id, "stage-abandoned".to_string()),
    ];
    db.backend
        .execute(
            "UPDATE staged_releases SET state = 'releasing'
             WHERE registry_id = ?1 AND stage_id = 'stage-releasing'",
            &vals![registry_id],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE staged_releases SET updated_at = ?2
             WHERE registry_id = ?1 AND stage_id = 'stage-touched'",
            &vals![registry_id, cutoff + 1],
        )
        .await
        .unwrap();

    // NEW-PUB-2: only the still-draft, still-expired row may be deleted.
    let deleted = db
        .delete_abandoned_staged_release_candidates(&candidates, cutoff)
        .await
        .unwrap();
    assert_eq!(deleted, 1);

    let remaining: Vec<String> = db
        .backend
        .query(
            "SELECT stage_id FROM staged_releases WHERE registry_id = ?1 ORDER BY stage_id",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get(0).unwrap())
        .collect();
    assert_eq!(remaining, vec!["stage-releasing", "stage-touched"]);
}

#[tokio::test]
async fn mark_index_empty_at_generation_rejects_stale_generation() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("empty-gen-org", "Empty Gen Org")
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "empty-gen", "public", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "empty-gen-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("empty-gen-bucket"),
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
        .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
            surface: crate::db::SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "p1".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE surface_placement_observations
             SET state = 'ready', completeness = 'complete'
             WHERE placement_id = ?1",
            &vals![placement.id],
        )
        .await
        .unwrap();

    let starting_generation = db
        .index_status(registry_id)
        .await
        .unwrap()
        .unwrap()
        .generation;

    // A faster indexer commits a real snapshot, advancing generation.
    let snapshot = IndexSnapshot {
        commit: "a".repeat(40),
        name: "empty-gen".into(),
        ..Default::default()
    };
    db.apply_snapshot_from_placement_at_generation(
        registry_id,
        &snapshot,
        Some(placement.id),
        Some(starting_generation),
    )
    .await
    .unwrap();

    // NEW-PUB-3: the slow indexer trying to mark empty at `starting_generation`
    // must fail closed and leave the fresh index intact.
    assert!(
        db.mark_index_empty_from_placement_at_generation(
            registry_id,
            placement.id,
            Some(starting_generation),
        )
        .await
        .is_err()
    );
    let status = db.index_status(registry_id).await.unwrap().unwrap();
    assert_eq!(status.state, "fresh");
    assert_eq!(
        status.last_indexed_commit.as_deref(),
        Some("a".repeat(40).as_str())
    );
}

#[tokio::test]
async fn advance_registry_publication_fences_concurrent_pointer_writers_unsealed_sessions_and_sibling_stages()
 {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("pub-j-guards", &[], false)
        .await
        .unwrap();

    let make_pub = |pub_id: &'static str, generation: &'static str, digest_char: char| {
        let db = &db;
        async move {
            db.create_registry_publication(&crate::db::NewRegistryPublication {
                publication_id: pub_id.into(),
                registry_id,
                generation: generation.into(),
                manifest_digest: digest_char.to_string().repeat(64),
                refs_digest: "f".repeat(64),
                default_commit: None,
                parent_publication_id: None,
            })
            .await
            .unwrap();
        }
    };

    make_pub("pub-a", "gen-a", 'a').await;
    make_pub("pub-b", "gen-b", 'b').await;
    make_pub("pub-unsealed", "gen-u", 'c').await;

    // PUB-J3: publication with an unsealed ('accepting') manifest session cannot
    // enter `writing_pointers`.
    db.begin_registry_publication_manifest_session(
        "pub-unsealed",
        registry_id,
        &"c".repeat(64),
        1,
        "lease-u",
        10,
    )
    .await
    .unwrap();
    assert!(
        !db.advance_registry_publication("pub-unsealed", "preparing", "writing_pointers", 11)
            .await
            .unwrap(),
        "unsealed manifest session must block preparing->writing_pointers"
    );

    // PUB-J2: once pub-a enters `writing_pointers`, sibling pub-b is blocked.
    assert!(
        db.advance_registry_publication("pub-a", "preparing", "writing_pointers", 12)
            .await
            .unwrap()
    );
    assert!(
        !db.advance_registry_publication("pub-b", "preparing", "writing_pointers", 13)
            .await
            .unwrap(),
        "second concurrent writing_pointers publication must be rejected"
    );

    // Fail pub-a so pub-b is no longer blocked by another writing_pointers pub.
    db.fail_registry_publication("pub-a", 14).await.unwrap();

    // PUB-J4: a sibling staged release in `releasing` state must block pub-b.
    db.backend
        .execute(
            "INSERT INTO staged_releases
               (registry_id, stage_id, current_revision, release_id, source_branch,
                source_commit, inventory_digest, object_count, total_bytes,
                state, publication_id, created_at, updated_at)
             VALUES (?1, 'sibling-stage', 1, '1.0.0', 'main', 'commit-a', 'inv-a', 1, 10,
                     'releasing', 'pub-a', 14, 14)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        !db.advance_registry_publication("pub-b", "preparing", "writing_pointers", 15)
            .await
            .unwrap(),
        "sibling releasing staged release must block preparing->writing_pointers"
    );
}

#[tokio::test]
async fn set_current_registry_publication_retires_superseded_ready_heads_atomically() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("fallback-retire", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/fallback-retire"), None)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "fallback-retire".into(),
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

    for (pub_id, parent, ch, at) in [
        ("pub-head-1", None, '1', 100),
        ("pub-head-2", Some("pub-head-1"), '2', 200),
    ] {
        let hash = ch.to_string().repeat(64);
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_id.into(),
            registry_id,
            generation: format!("gen-{pub_id}"),
            manifest_digest: hash.clone(),
            refs_digest: "f".repeat(64),
            default_commit: None,
            parent_publication_id: parent.map(str::to_owned),
        })
        .await
        .unwrap();
        db.admit_registry_publication_manifest_objects(
            registry_id,
            pub_id,
            &[RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: hash.clone(),
                expected_size: 16,
                object_kind: "mutable_pointer".into(),
            }],
        )
        .await
        .unwrap();
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: pub_id.into(),
            placement_id: placement.id,
            required: true,
            state: "preparing".into(),
            observed_at: at,
        })
        .await
        .unwrap();
        let head_obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            pub_id,
            head_obj.id,
            placement.id,
            &hash,
            16,
            Some("\"etag-head\""),
            at,
        )
        .await
        .unwrap();
        assert!(
            db.advance_registry_publication(pub_id, "preparing", "writing_pointers", at)
                .await
                .unwrap()
        );
        let current_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
        let current_placement = db
            .begin_registry_pointer_advance(
                pub_id,
                current_placement.id,
                current_placement.resource_version,
                current_placement.watermark_resource_version.unwrap(),
                at + 1,
            )
            .await
            .unwrap();
        db.finalize_registry_pointer_advance(
            pub_id,
            current_placement.id,
            current_placement.resource_version,
            current_placement.watermark_resource_version.unwrap(),
            at + 2,
        )
        .await
        .unwrap();
        assert!(
            db.advance_registry_publication(pub_id, "writing_pointers", "ready", at + 3)
                .await
                .unwrap()
        );
        let state = db
            .registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap();
        db.set_current_registry_publication(registry_id, pub_id, Some(state.resource_version))
            .await
            .unwrap();
    }

    // PUB-P4: Fallback `set_current_registry_publication` must have atomically
    // retired `pub-head-1` when promoting `pub-head-2`.
    let first = db
        .registry_publication("pub-head-1")
        .await
        .unwrap()
        .unwrap();
    let second = db
        .registry_publication("pub-head-2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.state, "retired");
    assert!(first.retired_at.is_some());
    assert_eq!(second.state, "ready");
}

#[tokio::test]
async fn fail_abandoned_registry_publications_recovers_stale_rows_and_spares_live_or_releasing() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("abandoned-pubs", &[], false)
        .await
        .unwrap();

    for (pub_id, ch, created_at) in [
        ("pub-old-prep", '1', 100_i64),
        ("pub-fresh-prep", '2', 9_500_i64),
        ("pub-old-leased", '3', 100_i64),
        ("pub-old-releasing", '4', 100_i64),
    ] {
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: pub_id.into(),
            registry_id,
            generation: format!("gen-{pub_id}"),
            manifest_digest: ch.to_string().repeat(64),
            refs_digest: "e".repeat(64),
            default_commit: None,
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publications SET created_at = ?2 WHERE publication_id = ?1",
                &vals![pub_id, created_at],
            )
            .await
            .unwrap();
    }

    // Attach a manifest session to the abandoned publication so PUB-M4 cleanup
    // is verified as part of PUB-P5 recovery.
    db.begin_registry_publication_manifest_session(
        "pub-old-prep",
        registry_id,
        &"1".repeat(64),
        1,
        "stale-session-token",
        100,
    )
    .await
    .unwrap();

    // Protect `pub-old-leased` with an unexpired publish lease at `now = 10_000`.
    assert_eq!(
        db.acquire_publish_lease(registry_id, "pub-old-leased", 9_900)
            .await
            .unwrap(),
        None
    );

    // Protect `pub-old-releasing` with a `releasing` staged release.
    db.backend
        .execute(
            "INSERT INTO staged_releases
               (registry_id, stage_id, current_revision, release_id, source_branch,
                source_commit, inventory_digest, object_count, total_bytes,
                state, publication_id, created_at, updated_at)
             VALUES (?1, 'releasing-protect', 1, '1.0.0', 'main', 'c1', 'inv-1',
                     1, 10, 'releasing', 'pub-old-releasing', 100, 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    let failed = db
        .fail_abandoned_registry_publications_at(10_000, 1_000, 100)
        .await
        .unwrap();
    assert_eq!(failed, 1);

    assert_eq!(
        db.registry_publication("pub-old-prep")
            .await
            .unwrap()
            .unwrap()
            .state,
        "failed"
    );
    assert!(
        db.registry_publication_manifest_session("pub-old-prep")
            .await
            .unwrap()
            .is_none(),
        "abandoned publication recovery must delete its manifest session"
    );
    assert_eq!(
        db.registry_publication("pub-fresh-prep")
            .await
            .unwrap()
            .unwrap()
            .state,
        "preparing"
    );
    assert_eq!(
        db.registry_publication("pub-old-leased")
            .await
            .unwrap()
            .unwrap()
            .state,
        "preparing"
    );
    assert_eq!(
        db.registry_publication("pub-old-releasing")
            .await
            .unwrap()
            .unwrap()
            .state,
        "preparing"
    );
}

#[tokio::test]
async fn prune_abandoned_staged_releases_fails_bound_preparing_publication_and_drops_session() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("prune-stage-pub", &[], false)
        .await
        .unwrap();
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-draft-abandoned".into(),
        registry_id,
        generation: "gen-draft-abandoned".into(),
        manifest_digest: "7".repeat(64),
        refs_digest: "8".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.begin_registry_publication_manifest_session(
        "pub-draft-abandoned",
        registry_id,
        &"7".repeat(64),
        1,
        "draft-session-token",
        100,
    )
    .await
    .unwrap();
    db.backend
        .execute(
            "INSERT INTO staged_releases
               (registry_id, stage_id, current_revision, release_id, source_branch,
                source_commit, inventory_digest, object_count, total_bytes,
                state, publication_id, created_at, updated_at)
             VALUES (?1, 'abandoned-draft', 1, '1.0.0', 'main', 'c1', 'inv-1',
                     1, 10, 'draft', 'pub-draft-abandoned', 100, 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    let pruned = db.prune_abandoned_staged_releases(500, 10).await.unwrap();
    assert_eq!(pruned, 1);
    assert_eq!(
        db.registry_publication("pub-draft-abandoned")
            .await
            .unwrap()
            .unwrap()
            .state,
        "failed"
    );
    assert!(
        db.registry_publication_manifest_session("pub-draft-abandoned")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn pointer_fence_and_watermark_restore_enforce_head_lease_and_verified_presence() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("pointer-fence-restore", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/var/lib/aos-hub/pointer-fence"), None)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "primary".into(),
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

    // Commit pub-1 with mutable pointer `HEAD`.
    let hash1 = "1".repeat(64);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-1".into(),
        registry_id,
        generation: "gen-1".into(),
        manifest_digest: hash1.clone(),
        refs_digest: "a".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-1",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash1.clone(),
            expected_size: 10,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-1".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 10,
    })
    .await
    .unwrap();
    let head_obj = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
        .await
        .unwrap()
        .unwrap();
    db.record_registry_publication_object_presence(
        "pub-1",
        head_obj.id,
        placement.id,
        &hash1,
        10,
        Some("\"etag-1\""),
        10,
    )
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication("pub-1", "preparing", "writing_pointers", 11)
            .await
            .unwrap()
    );
    let p = db.surface_placement(placement.id).await.unwrap().unwrap();
    let p = db
        .begin_registry_pointer_advance(
            "pub-1",
            p.id,
            p.resource_version,
            p.watermark_resource_version.unwrap(),
            12,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        "pub-1",
        p.id,
        p.resource_version,
        p.watermark_resource_version.unwrap(),
        13,
    )
    .await
    .unwrap();
    let st = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(registry_id, "pub-1", st.resource_version, 14)
        .await
        .unwrap();

    // Start pub-2 on parent pub-1 and enter `writing_pointers` under a live lease.
    let hash2 = "2".repeat(64);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-2".into(),
        registry_id,
        generation: "gen-2".into(),
        manifest_digest: hash2.clone(),
        refs_digest: "b".repeat(64),
        default_commit: None,
        parent_publication_id: Some("pub-1".into()),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-2",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash2.clone(),
            expected_size: 12,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-2".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 20,
    })
    .await
    .unwrap();
    assert_eq!(
        db.acquire_publish_lease(registry_id, "pub-2", 20)
            .await
            .unwrap(),
        None
    );
    assert!(
        db.advance_registry_publication_fenced(
            "pub-2",
            "preparing",
            "writing_pointers",
            21,
            Some("pub-2"),
        )
        .await
        .unwrap()
    );
    let p = db.surface_placement(placement.id).await.unwrap().unwrap();
    db.begin_registry_pointer_advance(
        "pub-2",
        p.id,
        p.resource_version,
        p.watermark_resource_version.unwrap(),
        22,
    )
    .await
    .unwrap();

    // PUB-P6: Fence succeeds for active holder and refuses wrong/expired lease.
    db.verify_registry_publication_pointer_fence("pub-2", registry_id, Some("pub-2"), 23)
        .await
        .unwrap();
    assert!(
        db.verify_registry_publication_pointer_fence("pub-2", registry_id, Some("other"), 23)
            .await
            .is_err()
    );
    assert!(
        db.verify_registry_publication_pointer_fence("pub-2", registry_id, Some("pub-2"), 1000)
            .await
            .is_err()
    );

    // Record overwritten pointer presence for pub-2, then fail pub-2.
    db.record_registry_publication_object_presence(
        "pub-2",
        head_obj.id,
        placement.id,
        &hash2,
        12,
        Some("\"etag-2\""),
        24,
    )
    .await
    .unwrap();
    db.fail_registry_publication("pub-2", 25).await.unwrap();
    // Fence must now fail closed because pub-2 is no longer in `writing_pointers`.
    assert!(
        db.verify_registry_publication_pointer_fence("pub-2", registry_id, Some("pub-2"), 26)
            .await
            .is_err()
    );

    // PUB-P2: Watermark restoration refuses while `object_placements` still has pub-2's hash.
    assert!(
        !db.restore_registry_placement_watermark(registry_id, placement.id, "pub-2", "pub-1", 27)
            .await
            .unwrap(),
        "watermark cannot be reinstated until pub-1 pointer presence is verified"
    );

    // Record verified restored presence of pub-1's pointer, then reinstate watermark.
    db.record_restored_publication_pointer_presence(
        "pub-1",
        head_obj.id,
        placement.id,
        &hash1,
        10,
        Some("\"etag-1-restored\""),
        28,
    )
    .await
    .unwrap();
    assert!(
        db.restore_registry_placement_watermark(registry_id, placement.id, "pub-2", "pub-1", 29)
            .await
            .unwrap()
    );
    let restored_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    assert_eq!(
        restored_placement.mutable_publication_id.as_deref(),
        Some("pub-1")
    );
    assert!(
        restored_placement
            .watermark_pending_publication_id
            .is_none()
    );
}

#[tokio::test]
async fn index_install_fences_build_owner_and_pins_current_publication_head() {
    use crate::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, RegistryIndexBuildClaim,
        RegistryIndexBuildOwnerFence, RegistryIndexInstallFence, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };

    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("index-head-pin", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/index-head-pin"), None)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "index-head-pin".into(),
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

    // Commit pub-1 as authoritative head.
    let commit1 = "1".repeat(40);
    let refs1 = "a".repeat(64);
    let hash1 = "b".repeat(64);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-1".into(),
        registry_id,
        generation: "gen-1".into(),
        manifest_digest: "c".repeat(64),
        refs_digest: refs1.clone(),
        default_commit: Some(commit1.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-1",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash1.clone(),
            expected_size: 10,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    let head_obj = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
        .await
        .unwrap()
        .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-1".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 10,
    })
    .await
    .unwrap();
    db.record_registry_publication_object_presence(
        "pub-1",
        head_obj.id,
        placement.id,
        &hash1,
        10,
        Some("\"etag-1\""),
        10,
    )
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication("pub-1", "preparing", "writing_pointers", 11)
            .await
            .unwrap()
    );
    let p = db.surface_placement(placement.id).await.unwrap().unwrap();
    let p = db
        .begin_registry_pointer_advance(
            "pub-1",
            p.id,
            p.resource_version,
            p.watermark_resource_version.unwrap(),
            11,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        "pub-1",
        p.id,
        p.resource_version,
        p.watermark_resource_version.unwrap(),
        12,
    )
    .await
    .unwrap();
    let state = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(registry_id, "pub-1", state.resource_version, 13)
        .await
        .unwrap();

    // Claim a build lease on `registry_index_build_heads`.
    let build_id = "1".repeat(32);
    let now = aos_hub_model::clock::now_unix_secs();
    let RegistryIndexBuildClaim::Acquired {
        owner_token,
        base_generation,
        ..
    } = db
        .claim_registry_index_build(registry_id, &build_id, now, 300)
        .await
        .unwrap()
    else {
        panic!("expected index build claim");
    };

    let snap_pub1 = IndexSnapshot {
        commit: commit1.clone(),
        name: "Indexed pub-1".into(),
        refs_digest: Some(refs1.clone()),
        ..Default::default()
    };

    // Unowned install while an active build lease exists is refused.
    assert!(
        db.apply_snapshot_from_placement_fenced(
            registry_id,
            &snap_pub1,
            Some(placement.id),
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base_generation)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: None,
            },
        )
        .await
        .is_err(),
        "unowned install must be refused while a live build lease holds the registry"
    );

    // Wrong owner token or expired build lease is refused.
    assert!(
        db.apply_snapshot_from_placement_fenced(
            registry_id,
            &snap_pub1,
            Some(placement.id),
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base_generation)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: Some(RegistryIndexBuildOwnerFence {
                    build_id: build_id.clone(),
                    owner_token: "f".repeat(32),
                    now,
                }),
            },
        )
        .await
        .is_err()
    );
    assert!(
        db.apply_snapshot_from_placement_fenced(
            registry_id,
            &snap_pub1,
            Some(placement.id),
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base_generation)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: Some(RegistryIndexBuildOwnerFence {
                    build_id: build_id.clone(),
                    owner_token: owner_token.clone(),
                    now: now + 600,
                }),
            },
        )
        .await
        .is_err()
    );

    // Snapshot with mismatched refs_digest or mismatched publication head is refused.
    let wrong_refs_snap = IndexSnapshot {
        commit: commit1.clone(),
        name: "Wrong refs".into(),
        refs_digest: Some("9".repeat(64)),
        ..Default::default()
    };
    assert!(
        db.apply_snapshot_from_placement_fenced(
            registry_id,
            &wrong_refs_snap,
            Some(placement.id),
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base_generation)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: Some(RegistryIndexBuildOwnerFence {
                    build_id: build_id.clone(),
                    owner_token: owner_token.clone(),
                    now,
                }),
            },
        )
        .await
        .is_err()
    );

    // Marking empty while a committed publication head exists is refused.
    assert!(
        db.mark_index_empty_from_placement_fenced(
            registry_id,
            placement.id,
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base_generation)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: Some(RegistryIndexBuildOwnerFence {
                    build_id: build_id.clone(),
                    owner_token: owner_token.clone(),
                    now,
                }),
            },
        )
        .await
        .is_err()
    );

    // Exact build owner + head pin succeeds and records `registry_index_publication_state`.
    db.apply_snapshot_from_placement_fenced(
        registry_id,
        &snap_pub1,
        Some(placement.id),
        &RegistryIndexInstallFence {
            expected_generation: Some(Some(base_generation)),
            expected_publication_id: Some(Some("pub-1".into())),
            build_owner: Some(RegistryIndexBuildOwnerFence {
                build_id: build_id.clone(),
                owner_token: owner_token.clone(),
                now,
            }),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        db.registry_index_publication_id(registry_id)
            .await
            .unwrap()
            .as_deref(),
        Some("pub-1")
    );

    // Commit pub-2 as the newer head, then confirm an index build pinned to
    // stale pub-1 is refused even with a valid build lease!
    let status1 = db.index_status(registry_id).await.unwrap().unwrap();
    db.complete_registry_index_build(
        registry_id,
        &build_id,
        &owner_token,
        base_generation,
        base_generation + 1,
        status1.generation,
        status1.content_digest.as_deref(),
        now + 1,
    )
    .await
    .unwrap();

    let commit2 = "2".repeat(40);
    let refs2 = "e".repeat(64);
    let hash2 = "d".repeat(64);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-2".into(),
        registry_id,
        generation: "gen-2".into(),
        manifest_digest: "f".repeat(64),
        refs_digest: refs2.clone(),
        default_commit: Some(commit2.clone()),
        parent_publication_id: Some("pub-1".into()),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-2",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: hash2.clone(),
            expected_size: 12,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-2".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 20,
    })
    .await
    .unwrap();
    db.record_registry_publication_object_presence(
        "pub-2",
        head_obj.id,
        placement.id,
        &hash2,
        12,
        Some("\"etag-2\""),
        20,
    )
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication("pub-2", "preparing", "writing_pointers", 21)
            .await
            .unwrap()
    );
    let p = db.surface_placement(placement.id).await.unwrap().unwrap();
    let p = db
        .begin_registry_pointer_advance(
            "pub-2",
            p.id,
            p.resource_version,
            p.watermark_resource_version.unwrap(),
            21,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        "pub-2",
        p.id,
        p.resource_version,
        p.watermark_resource_version.unwrap(),
        22,
    )
    .await
    .unwrap();
    let state = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(registry_id, "pub-2", state.resource_version, 23)
        .await
        .unwrap();

    let build2 = "2".repeat(32);
    let RegistryIndexBuildClaim::Acquired {
        owner_token: owner2,
        base_generation: base2,
        ..
    } = db
        .claim_registry_index_build(registry_id, &build2, now + 2, 300)
        .await
        .unwrap()
    else {
        panic!("expected second build claim");
    };
    assert!(
        db.apply_snapshot_from_placement_fenced(
            registry_id,
            &snap_pub1,
            Some(placement.id),
            &RegistryIndexInstallFence {
                expected_generation: Some(Some(base2)),
                expected_publication_id: Some(Some("pub-1".into())),
                build_owner: Some(RegistryIndexBuildOwnerFence {
                    build_id: build2.clone(),
                    owner_token: owner2.clone(),
                    now: now + 2,
                }),
            },
        )
        .await
        .is_err(),
        "stale index install built against superseded pub-1 must be refused after pub-2 committed"
    );
}

#[tokio::test]
async fn list_reusable_container_release_snapshots_verifies_full_graph_and_disqualifies_drift() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("oci-reuse-org", "OCI Reuse Org")
        .await
        .unwrap();
    let binding_id = create_test_binding(&db, org_id, "oci-reuse-binding", "/tmp/oci-reuse").await;
    let registry_id = db
        .create_managed_registry(org_id, "", "oci-reuse-reg", "public", &[], false)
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
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    let placement_observation_version = placement.observation_version.unwrap();

    let repo_id = 51001_i64;
    db.backend
        .execute(
            "INSERT INTO oci_repositories
               (id, registry_id, name, lifecycle_state, created_at, updated_at)
             VALUES (?1, ?2, 'aos', 'active', 1, 1)",
            &vals![repo_id, registry_id],
        )
        .await
        .unwrap();

    let insert_oci_object = async |encoded: &str,
                                   media_type: &str,
                                   object_kind: &str,
                                   byte_size: i64,
                                   artifact_type: Option<&str>,
                                   subject_digest: Option<&str>,
                                   etag: &str|
           -> (SurfaceObjectRecord, String) {
        let digest = format!("sha256:{encoded}");
        let surface_obj = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::Registry(registry_id),
                object_key: format!("oci/blobs/sha256/{encoded}"),
                content_hash: Some(encoded.to_string()),
                size: Some(byte_size),
                object_kind: "immutable".to_string(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        let mut stmts = vec![
            Statement::new(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type,
                    surface_object_id, quota_bytes, lifecycle_state,
                    created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?3, 'active', 1, 1)",
                vals![registry_id, digest, byte_size, media_type, surface_obj.id].to_vec(),
            ),
            Statement::new(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind,
                    media_type, linked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                vals![repo_id, registry_id, digest, object_kind, media_type].to_vec(),
            ),
            Statement::new(
                "INSERT INTO object_placements
                   (surface_object_id, cache_id, registry_id, placement_id,
                    state, observed_hash, observed_size, etag,
                    observed_inventory_generation, observed_at,
                    catalog_object_resource_version)
                 VALUES (?1, NULL, ?2, ?3, 'present', ?4, ?5, ?6, 1, 1, ?7)",
                vals![
                    surface_obj.id,
                    registry_id,
                    placement.id,
                    encoded,
                    byte_size,
                    etag,
                    surface_obj.resource_version
                ]
                .to_vec(),
            ),
        ];
        if object_kind == "manifest" {
            stmts.push(Statement::new(
                "INSERT INTO oci_manifests
                   (registry_id, digest, media_type, byte_size,
                    schema_version, artifact_type, subject_digest,
                    config_digest, annotations_json, descriptor_count,
                    created_at)
                 VALUES (?1, ?2, ?3, ?4, 2, ?5, ?6, NULL, '{}', 1, 1)",
                vals![
                    registry_id,
                    digest,
                    media_type,
                    byte_size,
                    artifact_type,
                    subject_digest
                ]
                .to_vec(),
            ));
        }
        db.backend.batch(&stmts).await.unwrap();
        (surface_obj, digest)
    };

    let idx_encoded = "1".repeat(64);
    let (idx_obj, idx_digest) = insert_oci_object(
        &idx_encoded,
        "application/vnd.oci.image.index.v1+json",
        "manifest",
        512,
        None,
        None,
        "\"etag-idx\"",
    )
    .await;

    let plat_encoded = "2".repeat(64);
    let (plat_obj, plat_digest) = insert_oci_object(
        &plat_encoded,
        "application/vnd.oci.image.manifest.v1+json",
        "manifest",
        256,
        None,
        None,
        "\"etag-plat\"",
    )
    .await;
    db.backend
        .execute(
            "INSERT INTO oci_descriptor_edges
               (registry_id, manifest_digest, edge_role, ordinal, target_digest,
                media_type, byte_size, platform_os, platform_architecture,
                platform_variant, annotations_json, platform_os_version,
                platform_os_features_json)
             VALUES (?1, ?2, 'child', 0, ?3,
                     'application/vnd.oci.image.manifest.v1+json', 256,
                     'linux', 'amd64', NULL, '{}', NULL, '[]')",
            &vals![registry_id, idx_digest, plat_digest],
        )
        .await
        .unwrap();

    let mut required_descriptors = vec![
        VerifiedContainerReleaseDescriptor {
            role: ContainerReleaseDescriptorRole::Index,
            digest: idx_digest.clone(),
            media_type: "application/vnd.oci.image.index.v1+json".into(),
            byte_size: 512,
            surface_object_id: idx_obj.id,
            object_resource_version: idx_obj.resource_version,
            placement_id: placement.id,
            placement_resource_version: placement.resource_version,
            placement_observation_version,
            observed_inventory_generation: 1,
            observed_at: 1,
            strong_etag: "\"etag-idx\"".into(),
        },
        VerifiedContainerReleaseDescriptor {
            role: ContainerReleaseDescriptorRole::PlatformManifest,
            digest: plat_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            byte_size: 256,
            surface_object_id: plat_obj.id,
            object_resource_version: plat_obj.resource_version,
            placement_id: placement.id,
            placement_resource_version: placement.resource_version,
            placement_observation_version,
            observed_inventory_generation: 1,
            observed_at: 1,
            strong_etag: "\"etag-plat\"".into(),
        },
    ];

    let mandatory_evidence = [
        (
            "closure",
            ContainerReleaseDescriptorRole::NixClosure,
            "application/vnd.aos.nix-closure.v1+json",
            '3',
            'a',
        ),
        (
            "sbom",
            ContainerReleaseDescriptorRole::Sbom,
            "application/spdx+json",
            '4',
            'b',
        ),
        (
            "source",
            ContainerReleaseDescriptorRole::Source,
            "application/vnd.aos.source-closure.v1+json",
            '5',
            'c',
        ),
        (
            "license",
            ContainerReleaseDescriptorRole::License,
            "application/vnd.aos.license-report.v1+json",
            '6',
            'd',
        ),
        (
            "provenance",
            ContainerReleaseDescriptorRole::Provenance,
            "application/vnd.in-toto+json",
            '7',
            'e',
        ),
        (
            "signature",
            ContainerReleaseDescriptorRole::Signature,
            "application/vnd.dsse.envelope.v1+json",
            '8',
            'f',
        ),
    ];

    let mut evidence = Vec::new();
    let mut sbom_payload_obj_id = 0_i64;
    for (kind, role, media_type, ref_char, pay_char) in mandatory_evidence {
        let ref_encoded: String = std::iter::repeat_n(ref_char, 64).collect();
        let pay_encoded: String = std::iter::repeat_n(pay_char, 64).collect();
        let artifact_type = Some(media_type);
        let (ref_obj, ref_digest) = insert_oci_object(
            &ref_encoded,
            "application/vnd.oci.image.manifest.v1+json",
            "manifest",
            192,
            artifact_type,
            Some(&idx_digest),
            &format!("\"etag-ref-{kind}\""),
        )
        .await;
        let (pay_obj, pay_digest) = insert_oci_object(
            &pay_encoded,
            media_type,
            "blob",
            128,
            None,
            None,
            &format!("\"etag-pay-{kind}\""),
        )
        .await;
        if kind == "sbom" {
            sbom_payload_obj_id = pay_obj.id;
        }
        db.backend
            .execute(
                "INSERT INTO oci_descriptor_edges
                   (registry_id, manifest_digest, edge_role, ordinal, target_digest,
                    media_type, byte_size, platform_os, platform_architecture,
                    platform_variant, annotations_json, platform_os_version,
                    platform_os_features_json)
                 VALUES (?1, ?2, 'payload', 0, ?3, ?4, 128,
                         NULL, NULL, NULL, '{}', NULL, '[]')",
                &vals![registry_id, ref_digest, pay_digest, media_type],
            )
            .await
            .unwrap();
        required_descriptors.push(VerifiedContainerReleaseDescriptor {
            role,
            digest: ref_digest.clone(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            byte_size: 192,
            surface_object_id: ref_obj.id,
            object_resource_version: ref_obj.resource_version,
            placement_id: placement.id,
            placement_resource_version: placement.resource_version,
            placement_observation_version,
            observed_inventory_generation: 1,
            observed_at: 1,
            strong_etag: format!("\"etag-ref-{kind}\""),
        });
        evidence.push(ContainerReleaseEvidenceSnapshot {
            kind: kind.into(),
            digest: pay_digest,
            media_type: media_type.into(),
            referrer_digest: ref_digest,
        });
    }

    let artifacts = Vec::<ReleaseSnapshotArtifact>::new();
    let snapshot = IndexSnapshot {
        commit: "c".repeat(64),
        name: "oci-reuse-reg".into(),
        releases: vec![ReleaseRow {
            semver: "1.0.0".into(),
            tag_oid: "b".repeat(64),
            commit_oid: "c".repeat(64),
            signer: Some("fixture-key".into()),
            tagged_at: Some(1),
            pack_present: true,
        }],
        release_artifact_snapshots: vec![ReleaseArtifactSnapshot {
            release_tag: "1.0.0".into(),
            source_commit: "c".repeat(64),
            verified_tag_oid: "b".repeat(64),
            manifest_digest: hex::encode(sha2::Sha256::digest(
                serde_json::to_vec(&artifacts).unwrap(),
            )),
            artifacts,
            container_release: Some(ContainerReleaseRootSnapshot {
                repository: "aos".into(),
                container_name: "aos".into(),
                index_digest: idx_digest.clone(),
                index_media_type: "application/vnd.oci.image.index.v1+json".into(),
                index_size: 512,
                catalog_digest: "d".repeat(64),
                package_name: "aos".into(),
                closure_members: Vec::new(),
                layers: Vec::new(),
                evidence,
                required_descriptors,
            }),
        }],
        ..IndexSnapshot::default()
    };
    db.apply_snapshot_from_placement(registry_id, &snapshot, Some(placement.id))
        .await
        .unwrap();

    // 1. Valid complete container release snapshot reuses cleanly.
    let (all_tags, reusable) = db
        .list_reusable_container_release_snapshots(registry_id, Some(placement.id))
        .await
        .unwrap();
    assert!(all_tags.contains("1.0.0"));
    assert!(
        reusable.contains_key("1.0.0"),
        "complete verified container release must be reusable at its exact placement"
    );

    // 2. Wrong placement_id disqualifies reuse while keeping tag in all_tags.
    let (tags_wrong_p, reusable_wrong_p) = db
        .list_reusable_container_release_snapshots(registry_id, Some(placement.id + 999))
        .await
        .unwrap();
    assert!(tags_wrong_p.contains("1.0.0"));
    assert!(!reusable_wrong_p.contains_key("1.0.0"));

    // 3. Missing payload blob presence on the placement disqualifies reuse!
    db.backend
        .execute(
            "UPDATE object_placements SET state = 'missing' WHERE surface_object_id = ?1",
            &vals![sbom_payload_obj_id],
        )
        .await
        .unwrap();
    let (tags_missing_pay, reusable_missing_pay) = db
        .list_reusable_container_release_snapshots(registry_id, Some(placement.id))
        .await
        .unwrap();
    assert!(tags_missing_pay.contains("1.0.0"));
    assert!(
        !reusable_missing_pay.contains_key("1.0.0"),
        "missing evidence payload blob presence must disqualify reuse"
    );

    // Restore payload presence, then delete one mandatory evidence row -> disqualified!
    db.backend
        .execute(
            "UPDATE object_placements SET state = 'present' WHERE surface_object_id = ?1",
            &vals![sbom_payload_obj_id],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "DELETE FROM oci_release_evidence WHERE registry_id = ?1 AND evidence_kind = 'license'",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let (tags_incomplete, reusable_incomplete) = db
        .list_reusable_container_release_snapshots(registry_id, Some(placement.id))
        .await
        .unwrap();
    assert!(tags_incomplete.contains("1.0.0"));
    assert!(
        !reusable_incomplete.contains_key("1.0.0"),
        "incomplete mandatory evidence set must disqualify reuse"
    );
}
