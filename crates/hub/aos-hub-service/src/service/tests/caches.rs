//! Caches regression cases and contract checks.

use super::*;
use aos_hub_db::hybrid_ingress::HybridCacheUploadAdmissionRequest;

#[tokio::test]
async fn release_ability_graph_authorizes_before_lookup() {
    let (service, db, _lease, underprivileged_auth) = injected_service(vec![], vec![]).await;
    let org_id = db
        .create_org("ability-graph-auth", "Ability graph auth")
        .await
        .unwrap();
    db.create_managed_registry(org_id, "", "packages", "private", &[], true)
        .await
        .unwrap();
    let request = pb::GetReleaseAbilityGraphRequest {
        registry: "ability-graph-auth/packages".into(),
        release: String::new(),
        platform: String::new(),
    };

    assert!(matches!(
        service
            .get_release_ability_graph(None, request.clone())
            .await,
        Err(RpcError::Unauthenticated(_))
    ));
    assert!(matches!(
        service
            .get_release_ability_graph(Some(&underprivileged_auth), request)
            .await,
        Err(RpcError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn commit_advances_a_fully_reused_publication_without_uploads() {
    let (mut service, db, lease, auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("reuse-only", "Reuse only").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding-reuse-only",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("reuse-only"),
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
            binding_id: binding_id,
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

    let publication_id = "reuseonlypublication00000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "reuse-only-generation".into(),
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
        observed_at: 2,
    })
    .await
    .unwrap();

    for (path, kind, hash, size) in [
        ("nar/reused.nar.zst", "immutable", "d".repeat(64), 7),
        ("info/refs", "mutable_pointer", "e".repeat(64), 9),
    ] {
        db.admit_registry_publication_manifest_objects(
            registry_id,
            publication_id,
            &[aos_hub_db::db::RegistryPublicationManifestObject {
                object_key: path.into(),
                expected_hash: hash.clone(),
                expected_size: size,
                object_kind: kind.into(),
            }],
        )
        .await
        .unwrap();
        if path == "nar/reused.nar.zst" {
            let request = pb::CommitRegistryPublicationRequest {
                publication_id: publication_id.into(),
            };
            let refused = service
                .commit_registry_publication(Some(&auth), request)
                .await;
            assert!(matches!(refused, Err(RpcError::FailedPrecondition(_))));
            assert!(
                db.registry_publication(publication_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state
                    == "preparing"
            );
        }

        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), path)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            publication_id,
            object.id,
            placement.id,
            &hash,
            size,
            Some("reused"),
            3,
        )
        .await
        .unwrap();
    }

    service.lease = Arc::new(UnavailablePublishLease);
    let unavailable = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: publication_id.into(),
            },
        )
        .await;
    assert!(matches!(unavailable, Err(RpcError::Unavailable(_))));
    assert_eq!(
        db.registry_publication(publication_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "preparing"
    );
    assert_eq!(
        db.registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap()
            .current_publication_id,
        None
    );

    service.lease = lease;

    let request = pb::CommitRegistryPublicationRequest {
        publication_id: publication_id.into(),
    };
    let committed = service
        .commit_registry_publication(Some(&auth), request)
        .await
        .unwrap();

    let usage = db.org_usage(org_id).await.unwrap();
    assert_eq!((usage.used_bytes, usage.object_count), (16, 2));

    assert_eq!(committed.state, "ready");
    assert_eq!(committed.placements[0].state, "ready");
    assert_eq!(committed.objects.len(), 2);

    let listed = service
        .list_registry_publications(
            Some(&auth),
            pb::ListRegistryPublicationsRequest {
                registry: "reuse-only/main".into(),
                state: "ready".into(),
                page_size: 1,
                page_token: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(listed.publications.len(), 1);
    assert!(listed.publications[0].objects.is_empty());

    let request = pb::GetRegistryPublicationRequest {
        publication_id: publication_id.into(),
    };
    let shown = service
        .get_registry_publication(Some(&auth), request.clone())
        .await
        .unwrap();
    let refused = service.get_registry_publication(None, request).await;
    assert!(refused.is_err());
    assert_eq!(shown.objects.len(), 2);
    assert_eq!(
        db.registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap()
            .current_publication_id
            .as_deref(),
        Some(publication_id)
    );
}

#[tokio::test]
async fn cache_upload_batch_returns_replayable_proxy_tickets_in_input_order() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let request = pb::CreateCacheObjectUploadsRequest {
        cache_id: cache.stable_id,
        paths: vec!["nar/bulk-one.nar".into(), "nar/bulk-two.nar".into()],
        sizes: vec![11, 22],
        ..Default::default()
    };

    let first = service
        .create_cache_object_uploads(Some(&auth), request.clone())
        .await
        .unwrap();
    let replay = service
        .create_cache_object_uploads(Some(&auth), request)
        .await
        .unwrap();

    assert_eq!(first.uploads.len(), 2);
    assert_eq!(first.uploads[0].path, "nar/bulk-one.nar");
    assert_eq!(first.uploads[1].path, "nar/bulk-two.nar");
    assert!(
        first
            .uploads
            .iter()
            .all(|upload| upload.expires_at == 0 && !upload.upload_url.is_empty())
    );
    assert_eq!(
        first
            .uploads
            .iter()
            .map(|upload| upload.upload_ticket_id.as_str())
            .collect::<Vec<_>>(),
        replay
            .uploads
            .iter()
            .map(|upload| upload.upload_ticket_id.as_str())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn narinfo_batch_rejects_duplicate_identities_before_writing() {
    let (service, db, _lease, _auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let duplicate = pb::CacheNarinfo {
        store_hash: "duplicate".into(),
        narinfo: "invalid but never parsed".into(),
        nar_upload_ticket_id: String::new(),
    };

    let error = service
        .register_cache_narinfos_authorized(&cache, &[duplicate.clone(), duplicate])
        .await
        .unwrap_err();

    assert!(matches!(error, RpcError::InvalidArgument(_)));
}

#[tokio::test]
async fn presigned_preflight_failure_never_creates_a_ticket() {
    let (service, db, _lease, _auth) =
        injected_service_with_sealer(vec![], vec![], vec![SealerBehavior::Failure]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    assert!(
        service
            .mint_presigned_cache_write(&cache, "nar/direct-preflight.nar", 4, 9)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.test_cache_write_ticket_for_key("nar/direct-preflight.nar")
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn multipart_completion_requires_exact_confirmed_part_identities() {
    let mut durable = vec![WriteTicketPartRecord {
        part_number: 1,
        admitted_size: 4,
        body_digest: "0".repeat(64),
        state: "ambiguous".into(),
        etag: None,
    }];
    let requested = vec![PartTag {
        part_number: 1,
        etag: "etag-1".into(),
    }];
    assert!(!multipart_completion_matches(&durable, &requested, 4));
    durable[0].state = "confirmed".into();
    durable[0].etag = Some("etag-1".into());
    assert!(multipart_completion_matches(&durable, &requested, 4));
    assert!(!multipart_completion_matches(&durable, &requested, 5));

    durable.push(WriteTicketPartRecord {
        part_number: 3,
        admitted_size: 4,
        body_digest: "1".repeat(64),
        state: "confirmed".into(),
        etag: Some("etag-3".into()),
    });
    let requested_with_gap = vec![
        PartTag {
            part_number: 1,
            etag: "etag-1".into(),
        },
        PartTag {
            part_number: 3,
            etag: "etag-3".into(),
        },
    ];
    assert!(!multipart_completion_matches(
        &durable,
        &requested_with_gap,
        8
    ));
}

#[test]
fn nix_cache_info_shape() {
    let s = render_nix_cache_info(true, 40);
    assert!(s.contains("StoreDir: /nix/store"), "{s}");
    assert!(s.contains("WantMassQuery: 1"), "{s}");
    assert!(s.contains("Priority: 40"), "{s}");
    assert!(render_nix_cache_info(false, 7).contains("WantMassQuery: 0"));
}

#[test]
fn retention_selector_canonicalization_is_server_owned() {
    let mut spec = pb::RetentionSubscriptionSpec {
        selector: Some(pb::RetentionSelector {
            current_catalog: false,
            channel_targets: Some(pb::ChannelTargetSelector {
                all: false,
                names: vec!["stable".into(), "beta".into(), "stable".into()],
            }),
            recent_releases: None,
            release_tags: vec!["2.0.0".into(), "1.0.0".into(), "2.0.0".into()],
            semver: Some(pb::SemverRetentionSelector {
                requirement: " >=2.0.0 , <3.0.0 || =1.0.0 ".into(),
                include_prereleases: false,
            }),
            all_releases: false,
        }),
        removal_grace_seconds: 0,
    };
    RpcService::canonicalize_retention_spec(&mut spec).unwrap();
    let selector = spec.selector.unwrap();
    assert_eq!(selector.channel_targets.unwrap().names, ["beta", "stable"]);
    assert_eq!(selector.release_tags, ["1.0.0", "2.0.0"]);
    assert_eq!(
        selector.semver.unwrap().requirement,
        "<3.0.0,>=2.0.0||=1.0.0"
    );
}

#[test]
fn retention_selector_storage_json_is_canonical_object_order() {
    let selector = pb::RetentionSelector {
        current_catalog: true,
        channel_targets: Some(pb::ChannelTargetSelector {
            all: false,
            names: vec!["stable".into()],
        }),
        recent_releases: None,
        release_tags: vec!["1.0.0".into()],
        semver: None,
        all_releases: false,
    };

    let value = serde_json::to_value(&selector).unwrap();
    let stored = serde_json::to_string(&value).unwrap();
    let reparsed: serde_json::Value = serde_json::from_str(&stored).unwrap();

    assert!(reparsed.is_object());
    assert_eq!(serde_json::to_string(&reparsed).unwrap(), stored);
}

#[tokio::test]
async fn authenticated_public_cache_info_disables_shared_caching() {
    use crate::service::ReadAuthorization;

    let (service, db, _lease, _auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("public-info", "Public info").await.unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "public-info/cache",
            "Public cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();

    let anonymous = service
        .cache_serve(
            ReadAuthorization::AuthorizationHeader(None),
            &cache,
            "nix-cache-info",
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let authenticated = service
        .cache_serve(
            ReadAuthorization::PreauthorizedSession,
            &cache,
            "nix-cache-info",
            None,
        )
        .await
        .unwrap()
        .unwrap();

    assert_ne!(
        anonymous.headers()[axum::http::header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(
        authenticated.headers()[axum::http::header::CACHE_CONTROL],
        "private, no-store"
    );
}

#[tokio::test]
async fn hybrid_cache_upload_refuses_an_external_binding_before_put() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let path = "nar/hybrid-example.nar";
    let body = b"cache bytes";
    let upload = service
        .create_cache_object_uploads(
            Some(&auth),
            pb::CreateCacheObjectUploadsRequest {
                cache_id: cache.stable_id.clone(),
                path: path.into(),
                size: body.len() as u64,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let encoded_path = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(path);

    let error = service
        .admit_hybrid_cache_upload(
            Some(&auth),
            &cache.stable_id,
            &upload.upload_ticket_id,
            &encoded_path,
            HybridCacheUploadAdmissionRequest {
                size: body.len() as u64,
                sha256: hex::encode(Sha256::digest(body)),
                projection: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(error, RpcError::FailedPrecondition(_)));
}

#[tokio::test]
async fn hybrid_cache_preflight_authorizes_the_exact_ticket_before_body_read() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let path = "nar/preflight.nar";
    let upload = service
        .create_cache_object_uploads(
            Some(&auth),
            pb::CreateCacheObjectUploadsRequest {
                cache_id: cache.stable_id.clone(),
                path: path.into(),
                size: 11,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let encoded_path = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(path);

    assert!(matches!(
        service
            .preflight_hybrid_cache_upload(
                None,
                &cache.stable_id,
                &upload.upload_ticket_id,
                &encoded_path,
            )
            .await,
        Err(RpcError::Unauthenticated(_))
    ));
    assert!(matches!(
        service
            .preflight_hybrid_cache_upload(
                Some(&auth),
                &cache.stable_id,
                "wrong-ticket",
                &encoded_path,
            )
            .await,
        Err(RpcError::NotFound(_))
    ));
    assert!(matches!(
        service
            .preflight_hybrid_cache_upload(
                Some(&auth),
                &cache.stable_id,
                &upload.upload_ticket_id,
                &encoded_path,
            )
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn completed_cache_ticket_admits_identical_hybrid_retry_without_put() {
    let body = b"cache bytes";
    let (service, db, _lease, auth) = injected_service(
        vec![
            FetchBehavior::Missing,
            FetchBehavior::Missing,
            FetchBehavior::Evidence {
                bytes: body.to_vec(),
                strong_etag: "\"stored\"".into(),
            },
        ],
        vec![WriteBehavior::Success],
    )
    .await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let path = "nar/hybrid-retry.nar";
    let upload = service
        .create_cache_object_uploads(
            Some(&auth),
            pb::CreateCacheObjectUploadsRequest {
                cache_id: cache.stable_id.clone(),
                path: path.into(),
                size: body.len() as u64,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let encoded_path = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(path);
    service
        .upload_cache_object(
            Some(&auth),
            &cache.stable_id,
            &upload.upload_ticket_id,
            &encoded_path,
            body,
        )
        .await
        .unwrap();

    let admission = service
        .admit_hybrid_cache_upload(
            Some(&auth),
            &cache.stable_id,
            &upload.upload_ticket_id,
            &encoded_path,
            HybridCacheUploadAdmissionRequest {
                size: body.len() as u64,
                sha256: hex::encode(Sha256::digest(body)),
                projection: None,
            },
        )
        .await
        .unwrap();
    assert!(admission.completed);
    assert!(admission.object_key.is_none());
}

#[tokio::test]
async fn narinfo_batch_rejects_uninspectable_hash_before_writing() {
    let (service, db, _lease, _auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let narinfo = pb::CacheNarinfo {
        store_hash: "fleetgc".into(),
        narinfo: "StorePath: /nix/store/fleetgc-payload\nURL: nar/payload.nar\n".into(),
        nar_upload_ticket_id: String::new(),
    };

    let error = service
        .register_cache_narinfos_authorized(&cache, &[narinfo])
        .await
        .unwrap_err();

    assert!(matches!(error, RpcError::InvalidArgument(_)));
    assert!(
        db.surface_object_named(SurfaceTarget::BinaryCache(cache.id), "fleetgc.narinfo")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn commit_registry_publication_replay_promotes_stranded_ready_head_and_releases_lease() {
    let (service, db, lease, auth) = injected_service(vec![], vec![]).await;
    let org_id = db
        .create_org("replay-head-org", "Replay head org")
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding-replay-head",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("replay-head"),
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

    let pub1 = "replayheadpublication0000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub1.into(),
        registry_id,
        generation: "replay-gen-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(64)),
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
    for (path, kind, hash, size) in [
        ("nar/replay.nar.zst", "immutable", "d".repeat(64), 7),
        ("info/refs", "mutable_pointer", "e".repeat(64), 9),
    ] {
        db.admit_registry_publication_manifest_objects(
            registry_id,
            pub1,
            &[aos_hub_db::db::RegistryPublicationManifestObject {
                object_key: path.into(),
                expected_hash: hash.clone(),
                expected_size: size,
                object_kind: kind.into(),
            }],
        )
        .await
        .unwrap();
        let object = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), path)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            pub1,
            object.id,
            placement.id,
            &hash,
            size,
            Some("etag"),
            3,
        )
        .await
        .unwrap();
    }

    // Simulate a legacy crash window: lease is held and publication reached
    // `ready`, but `registry_publication_state.current_publication_id` was
    // never flipped.
    lease.acquire(registry_id, pub1, 4).await.unwrap();
    assert!(
        db.advance_registry_publication(pub1, "preparing", "writing_pointers", 4)
            .await
            .unwrap()
    );
    let begun = db
        .begin_registry_pointer_advance(
            pub1,
            placement.id,
            placement.resource_version,
            placement.watermark_resource_version.unwrap(),
            5,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        pub1,
        begun.id,
        begun.resource_version,
        begun.watermark_resource_version.unwrap(),
        6,
    )
    .await
    .unwrap();
    db.promote_registry_publication_mutable_objects(pub1)
        .await
        .unwrap();
    assert!(
        db.advance_registry_publication(pub1, "writing_pointers", "ready", 7)
            .await
            .unwrap()
    );
    assert_eq!(
        db.registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap()
            .current_publication_id,
        None
    );

    // Replaying commit_registry_publication promotes the stranded ready
    // publication to head AND releases the publish lease.
    let replayed = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: pub1.into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed.state, "ready");
    assert_eq!(
        db.registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap()
            .current_publication_id
            .as_deref(),
        Some(pub1)
    );
    // Another publication can now acquire the publish lease immediately.
    lease
        .acquire(registry_id, "next-publication-holder", 8)
        .await
        .unwrap();
    lease.release(registry_id, "next-publication-holder").await;

    // A second idempotent replay keeps `pub1` as head.
    let replayed_again = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: pub1.into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed_again.state, "ready");
    assert_eq!(
        db.registry_publication_state(registry_id)
            .await
            .unwrap()
            .unwrap()
            .current_publication_id
            .as_deref(),
        Some(pub1)
    );
}

#[tokio::test]
async fn abort_registry_publication_multipart_handles_partial_backends_and_possibly_completed() {
    let payload = b"verified-immutable-payload".to_vec();
    let payload_hash = hex::encode(Sha256::digest(&payload));
    let payload_size = i64::try_from(payload.len()).unwrap();

    let (service, db, _lease, auth) = injected_service(
        vec![
            // Upload 2 (PossiblyCompleted + absent object -> abort succeeds)
            FetchBehavior::Missing,
            // Upload 3 (PossiblyCompleted + exact immutable match -> abort succeeds)
            FetchBehavior::Evidence {
                bytes: payload.clone(),
                strong_etag: "\"etag-match\"".into(),
            },
            // Upload 4 (PossiblyCompleted + mismatched object -> abort fails closed)
            FetchBehavior::Evidence {
                bytes: b"unexpected-corrupt-bytes".to_vec(),
                strong_etag: "\"etag-bad\"".into(),
            },
        ],
        vec![
            // Upload 1: partial backend (1 of 2 created) -> abort succeeds
            WriteBehavior::Success,
            // Upload 2: PossiblyCompleted -> readback Missing -> abort succeeds
            WriteBehavior::AbortPossiblyCompleted,
            // Upload 3: PossiblyCompleted -> readback matching immutable -> abort succeeds
            WriteBehavior::AbortPossiblyCompleted,
            // Upload 4: PossiblyCompleted -> readback mismatch -> abort fails closed
            WriteBehavior::AbortPossiblyCompleted,
        ],
    )
    .await;

    let org_id = db.create_org("mp-abort", "MP Abort").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding-mp-abort",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("mp-abort"),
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
    let p1 = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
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
    let p2 = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "secondary".into(),
            binding_id,
            prefix: "p2".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();

    let pub_id = "mpabortpublication0000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "mp-abort-gen".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("c".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    for p in [&p1, &p2] {
        db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
            publication_id: pub_id.into(),
            placement_id: p.id,
            required: true,
            state: "preparing".into(),
            observed_at: 1,
        })
        .await
        .unwrap();
    }
    db.admit_registry_publication_manifest_objects(
        registry_id,
        pub_id,
        &[aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: "objects/mp-abort".into(),
            expected_hash: payload_hash.clone(),
            expected_size: payload_size,
            object_kind: "immutable".into(),
        }],
    )
    .await
    .unwrap();
    let obj = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "objects/mp-abort")
        .await
        .unwrap()
        .unwrap();

    let seed_upload = |upload_id: &str, attach_backend: bool| {
        let db = Arc::clone(&db);
        let upload_id = upload_id.to_string();
        let pub_id = pub_id.to_string();
        let p1_id = p1.id;
        let p1_ver = p1.resource_version;
        let obj_id = obj.id;
        async move {
            let now = aos_hub_model::clock::now_unix_secs();
            db.fixture_backend()
                .execute(
                    "INSERT INTO registry_publication_multipart_uploads
                           (upload_id, publication_id, registry_id, surface_object_id,
                            state, active_object_slot, expires_at, created_at)
                         VALUES (?1, ?2, ?3, ?4, 'active', 1, ?5, ?6)",
                    &[
                        aos_hub_db::value::Value::Text(upload_id.clone()),
                        aos_hub_db::value::Value::Text(pub_id),
                        aos_hub_db::value::Value::Int(registry_id),
                        aos_hub_db::value::Value::Int(obj_id),
                        aos_hub_db::value::Value::Int(now + 300),
                        aos_hub_db::value::Value::Int(now),
                    ],
                )
                .await
                .unwrap();
            if attach_backend {
                db.fixture_backend()
                    .execute(
                        "INSERT INTO registry_publication_multipart_backends
                               (upload_id, placement_id, placement_resource_version,
                                backend_upload_id, state)
                             VALUES (?1, ?2, ?3, 'backend-1', 'ready')",
                        &[
                            aos_hub_db::value::Value::Text(upload_id.clone()),
                            aos_hub_db::value::Value::Int(p1_id),
                            aos_hub_db::value::Value::Int(p1_ver),
                        ],
                    )
                    .await
                    .unwrap();
            }
            db.registry_publication_multipart_upload(&upload_id)
                .await
                .unwrap()
                .unwrap()
        }
    };

    // CACHE-39a: 0 backends created (creation crashed before attaching any backend).
    let zero_backend = seed_upload("mp-abort-zero", false).await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), zero_backend)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-abort-zero")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // CACHE-39b: Partial backend creation (1 of 2 required placements created).
    let partial = seed_upload("mp-abort-partial", true).await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), partial)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-abort-partial")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // CACHE-40a: PossiblyCompleted + absent object on read-back -> settles aborted.
    let absent = seed_upload("mp-abort-absent", true).await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), absent)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-abort-absent")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // CACHE-40b / NEW-CACHE-4: PossiblyCompleted + verified matching immutable
    // bytes -> records object presence & charges org_usage before settling.
    let usage_before_verified = db.org_usage(org_id).await.unwrap().used_bytes;
    let verified = seed_upload("mp-abort-verified", true).await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), verified)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-abort-verified")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );
    let presence_state: Option<String> = db
        .fixture_backend()
        .query_opt(
            "SELECT state FROM object_placements
             WHERE surface_object_id = ?1 AND placement_id = ?2",
            &[
                aos_hub_db::value::Value::Int(obj.id),
                aos_hub_db::value::Value::Int(p1.id),
            ],
        )
        .await
        .unwrap()
        .map(|row| row.get(0).unwrap());
    assert_eq!(
        presence_state.as_deref(),
        Some("present"),
        "matching immutable bytes observed during PossiblyCompleted abort must record presence"
    );
    assert_eq!(
        db.org_usage(org_id).await.unwrap().used_bytes,
        usage_before_verified + payload_size,
        "matching immutable bytes observed during PossiblyCompleted abort must charge org_usage"
    );

    // CACHE-40c: PossiblyCompleted + mismatched bytes on read-back -> fails closed.
    let mismatch = seed_upload("mp-abort-mismatch", true).await;
    let err = service
        .abort_registry_publication_multipart_record(Some(&auth), mismatch)
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::FailedPrecondition(_)));
    assert_eq!(
        db.registry_publication_multipart_upload("mp-abort-mismatch")
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );
}

#[tokio::test]
async fn manifest_session_begin_resumes_same_caller_fences_competing_and_masks_sealed_token() {
    let (service, db, _lease, auth1) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("mres", "Manifest Resume").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "mres-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("mres-bucket"),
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
    db.fixture_backend()
        .execute(
            "UPDATE surface_placement_observations
             SET state = 'ready', completeness = 'complete'
             WHERE placement_id = ?1",
            &[aos_hub_db::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES (?1, 'write', 1, 'secret://write', 'valid', 1, 'w-fp', 'test', 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (?1, 'write', 1, 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "rfp".into(),
            capability_fingerprint: "cfp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev.revision)
        .await
        .unwrap();

    // Create a second distinct admin caller (`auth2`) with Publish permission.
    let user2 = db.create_user("caller2@example.test", None).await.unwrap();
    db.grant_membership("user", user2, "instance", Role::Owner.as_str())
        .await
        .unwrap();
    let token2_auth = crate::service::authentication::provisioned_test_auth(
        &db,
        Principal::user(user2),
        Scope::root(),
        &[Permission::Publish],
    )
    .await;
    let jwt2 = service.jwt_keys.mint(&token2_auth, 900).unwrap();
    let auth2 = format!("Bearer {jwt2}");

    let obj = pb::RegistryPublicationObjectInput {
        media_type: "text/plain; charset=utf-8".into(),
        path: "HEAD".into(),
        sha256: "a".repeat(64),
        byte_size: 16,
        kind: "mutable_pointer".into(),
    };
    let manifest_digest =
        crate::service::publication_manifest::canonical_registry_publication_manifest_digest(&[
            obj.clone(),
        ])
        .unwrap();
    let begin_req = pb::BeginRegistryPublicationManifestRequest {
        registry: "mres/main".into(),
        generation: "gen-resume".into(),
        refs_digest: "b".repeat(64),
        default_commit: String::new(),
        parent_publication_id: String::new(),
        manifest_digest,
        object_count: 1,
    };

    // NEW-PUB-6: same caller retrying BeginRegistryPublicationManifest resumes
    // cleanly without a 15-minute lockout and receives the same lease token.
    let first = service
        .begin_registry_publication_manifest(Some(&auth1), begin_req.clone())
        .await
        .unwrap();
    let retry = service
        .begin_registry_publication_manifest(Some(&auth1), begin_req.clone())
        .await
        .unwrap();
    assert_eq!(retry.publication_id, first.publication_id);
    assert_eq!(retry.lease_token, first.lease_token);
    assert!(!first.lease_token.is_empty());

    // PUB-M1: a competing caller hitting the unexpired session MUST be rejected.
    let competing = service
        .begin_registry_publication_manifest(Some(&auth2), begin_req.clone())
        .await;
    assert!(matches!(competing, Err(RpcError::FailedPrecondition(_))));

    // Append and seal.
    let chunk_digest =
        crate::service::publication_manifest::registry_publication_manifest_chunk_digest(&[
            obj.clone()
        ])
        .unwrap();
    service
        .append_registry_publication_manifest(
            Some(&auth1),
            pb::AppendRegistryPublicationManifestRequest {
                publication_id: first.publication_id.clone(),
                lease_token: first.lease_token.clone(),
                chunk_index: 0,
                chunk_digest,
                objects: vec![obj],
            },
        )
        .await
        .unwrap();
    service
        .seal_registry_publication_manifest(
            Some(&auth1),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: first.publication_id.clone(),
                lease_token: first.lease_token.clone(),
            },
        )
        .await
        .unwrap();

    // Resuming a sealed session masks `lease_token`, and idempotent seal read-back
    // succeeds with empty token while rejecting a mismatched non-empty token.
    let sealed = service
        .begin_registry_publication_manifest(Some(&auth1), begin_req)
        .await
        .unwrap();
    assert_eq!(sealed.state, "sealed");
    assert!(sealed.lease_token.is_empty());
    service
        .seal_registry_publication_manifest(
            Some(&auth1),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: first.publication_id.clone(),
                lease_token: String::new(),
            },
        )
        .await
        .unwrap();
    let stale_seal = service
        .seal_registry_publication_manifest(
            Some(&auth1),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: first.publication_id,
                lease_token: "wrong-stale-token".into(),
            },
        )
        .await;
    assert!(matches!(stale_seal, Err(RpcError::FailedPrecondition(_))));
}

#[tokio::test]
async fn begin_registry_publication_manifest_resumes_sealed_writing_pointers() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let org_id = db
        .create_org("mreswp", "Manifest Resume Writing Pointers")
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "mreswp-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("mreswp-bucket"),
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
    db.fixture_backend()
        .execute(
            "UPDATE surface_placement_observations
             SET state = 'ready', completeness = 'complete'
             WHERE placement_id = ?1",
            &[aos_hub_db::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES (?1, 'write', 1, 'secret://write', 'valid', 1, 'w-fp', 'test', 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (?1, 'write', 1, 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "rfp".into(),
            capability_fingerprint: "cfp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev.revision)
        .await
        .unwrap();

    let objects = vec![
        pb::RegistryPublicationObjectInput {
            media_type: "text/plain; charset=utf-8".into(),
            path: "HEAD".into(),
            sha256: "a".repeat(64),
            byte_size: 16,
            kind: "mutable_pointer".into(),
        },
        pb::RegistryPublicationObjectInput {
            media_type: "application/octet-stream".into(),
            path: "objects/aa/0123456789abcdef0123456789abcdef012345".into(),
            sha256: "c".repeat(64),
            byte_size: 32,
            kind: "immutable".into(),
        },
    ];
    let manifest_digest =
        crate::service::publication_manifest::canonical_registry_publication_manifest_digest(
            &objects,
        )
        .unwrap();
    let begin_req = pb::BeginRegistryPublicationManifestRequest {
        registry: "mreswp/main".into(),
        generation: "gen-wp-resume".into(),
        refs_digest: "b".repeat(64),
        default_commit: String::new(),
        parent_publication_id: String::new(),
        manifest_digest: manifest_digest.clone(),
        object_count: 2,
    };

    let session = service
        .begin_registry_publication_manifest(Some(&auth), begin_req.clone())
        .await
        .unwrap();
    let chunk_digest =
        crate::service::publication_manifest::registry_publication_manifest_chunk_digest(&objects)
            .unwrap();
    service
        .append_registry_publication_manifest(
            Some(&auth),
            pb::AppendRegistryPublicationManifestRequest {
                publication_id: session.publication_id.clone(),
                lease_token: session.lease_token.clone(),
                chunk_index: 0,
                chunk_digest,
                objects: objects.clone(),
            },
        )
        .await
        .unwrap();
    let initial_sealed = service
        .seal_registry_publication_manifest(
            Some(&auth),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: session.publication_id.clone(),
                lease_token: session.lease_token.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(initial_sealed.objects.len(), 2);

    // Transition the sealed publication into `writing_pointers` (simulating an
    // interrupted direct-upload run after immutable objects completed).
    assert!(
        db.advance_registry_publication(
            &session.publication_id,
            "preparing",
            "writing_pointers",
            10,
        )
        .await
        .unwrap()
    );

    // Resuming Begin -> Seal while in `writing_pointers` succeeds and returns
    // the masked sealed session and complete publication inventory.
    let resumed_session = service
        .begin_registry_publication_manifest(Some(&auth), begin_req.clone())
        .await
        .unwrap();
    assert_eq!(resumed_session.publication_id, session.publication_id);
    assert_eq!(resumed_session.state, "sealed");
    assert!(resumed_session.lease_token.is_empty());
    assert_eq!(resumed_session.lease_expires_at, 0);
    assert_eq!(resumed_session.object_count, 2);
    assert_eq!(resumed_session.admitted_object_count, 2);

    let resumed_pub = service
        .seal_registry_publication_manifest(
            Some(&auth),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: resumed_session.publication_id.clone(),
                lease_token: resumed_session.lease_token,
            },
        )
        .await
        .unwrap();
    assert_eq!(resumed_pub.publication_id, session.publication_id);
    assert_eq!(resumed_pub.state, "writing_pointers");
    assert_eq!(resumed_pub.objects.len(), 2);

    // Mismatched manifest_digest or object_count fails closed in `writing_pointers`.
    let mut wrong_digest = begin_req.clone();
    wrong_digest.manifest_digest = "f".repeat(64);
    assert!(matches!(
        service
            .begin_registry_publication_manifest(Some(&auth), wrong_digest)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));
    let mut wrong_count = begin_req.clone();
    wrong_count.object_count = 1;
    assert!(matches!(
        service
            .begin_registry_publication_manifest(Some(&auth), wrong_count)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    // Terminal states (`ready`, `retired`) and direct seal in `failed` fail
    // closed even when a sealed manifest session row still exists.
    // An already-committed `ready` publication with exact matching metadata
    // replays idempotently through both Begin and Seal, while mismatched
    // manifest/refs/parent/count fail closed.
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications
                SET state = 'ready', completed_at = 200, retired_at = NULL
              WHERE publication_id = ?1",
            &[aos_hub_db::value::Value::Text(
                session.publication_id.clone(),
            )],
        )
        .await
        .unwrap();
    let ready_begin = service
        .begin_registry_publication_manifest(Some(&auth), begin_req.clone())
        .await
        .expect("exact matching ready publication must replay idempotently");
    assert_eq!(ready_begin.publication_id, session.publication_id);
    assert_eq!(ready_begin.state, "sealed");
    assert!(ready_begin.lease_token.is_empty());
    let ready_sealed = service
        .seal_registry_publication_manifest(
            Some(&auth),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: ready_begin.publication_id.clone(),
                lease_token: ready_begin.lease_token.clone(),
            },
        )
        .await
        .expect("seal on exact matching ready publication must return ready publication");
    assert_eq!(ready_sealed.publication_id, session.publication_id);
    assert_eq!(ready_sealed.state, "ready");

    for mut bad_req in [
        {
            let mut r = begin_req.clone();
            r.manifest_digest = "f".repeat(64);
            r
        },
        {
            let mut r = begin_req.clone();
            r.refs_digest = "e".repeat(64);
            r
        },
        {
            let mut r = begin_req.clone();
            r.parent_publication_id = "other-parent".into();
            r
        },
        {
            let mut r = begin_req.clone();
            r.object_count = 3;
            r
        },
    ] {
        let _ = &mut bad_req;
        assert!(
            matches!(
                service
                    .begin_registry_publication_manifest(Some(&auth), bad_req)
                    .await,
                Err(RpcError::FailedPrecondition(_))
            ),
            "mismatched ready publication replay must fail closed"
        );
    }

    for (forbidden_state, completed_at, retired_at) in [
        (
            "retired",
            aos_hub_db::value::Value::Int(200),
            aos_hub_db::value::Value::Int(201),
        ),
        (
            "failed",
            aos_hub_db::value::Value::Int(200),
            aos_hub_db::value::Value::Null,
        ),
    ] {
        db.fixture_backend()
            .execute(
                "UPDATE registry_publications
                    SET state = ?2, completed_at = ?3, retired_at = ?4
                  WHERE publication_id = ?1",
                &[
                    aos_hub_db::value::Value::Text(session.publication_id.clone()),
                    aos_hub_db::value::Value::Text(forbidden_state.into()),
                    completed_at,
                    retired_at,
                ],
            )
            .await
            .unwrap();
        assert!(
            matches!(
                service
                    .seal_registry_publication_manifest(
                        Some(&auth),
                        pb::SealRegistryPublicationManifestRequest {
                            publication_id: session.publication_id.clone(),
                            lease_token: String::new(),
                        },
                    )
                    .await,
                Err(RpcError::FailedPrecondition(_))
            ),
            "direct seal must fail closed in publication state '{forbidden_state}'"
        );
        if forbidden_state != "failed" {
            assert!(
                matches!(
                    service
                        .begin_registry_publication_manifest(Some(&auth), begin_req.clone())
                        .await,
                    Err(RpcError::FailedPrecondition(_))
                ),
                "begin must fail closed in publication state '{forbidden_state}'"
            );
        }
    }

    // An unsealed (`accepting`) session in `writing_pointers` must also fail
    // closed through BeginRegistryPublicationManifest.
    let unsealed_obj = pb::RegistryPublicationObjectInput {
        media_type: "text/plain; charset=utf-8".into(),
        path: "HEAD".into(),
        sha256: "d".repeat(64),
        byte_size: 16,
        kind: "mutable_pointer".into(),
    };
    let unsealed_digest =
        crate::service::publication_manifest::canonical_registry_publication_manifest_digest(&[
            unsealed_obj,
        ])
        .unwrap();
    let unsealed_req = pb::BeginRegistryPublicationManifestRequest {
        registry: "mreswp/main".into(),
        generation: "gen-wp-unsealed".into(),
        refs_digest: "e".repeat(64),
        default_commit: String::new(),
        parent_publication_id: String::new(),
        manifest_digest: unsealed_digest,
        object_count: 1,
    };
    let unsealed_session = service
        .begin_registry_publication_manifest(Some(&auth), unsealed_req.clone())
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications SET state = 'writing_pointers' WHERE publication_id = ?1",
            &[aos_hub_db::value::Value::Text(
                unsealed_session.publication_id,
            )],
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .begin_registry_publication_manifest(Some(&auth), unsealed_req)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn begin_registry_publication_manifest_retries_failed_sealed_publication() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let org_id = db
        .create_org("mretry", "Manifest Retry Failed Sealed")
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "mretry-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("mretry-bucket"),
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
    db.fixture_backend()
        .execute(
            "UPDATE surface_placement_observations
             SET state = 'ready', completeness = 'complete'
             WHERE placement_id = ?1",
            &[aos_hub_db::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES (?1, 'write', 1, 'secret://write', 'valid', 1, 'w-fp', 'test', 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (?1, 'write', 1, 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "rfp".into(),
            capability_fingerprint: "cfp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev.revision)
        .await
        .unwrap();

    let objects = vec![
        pb::RegistryPublicationObjectInput {
            media_type: "text/plain; charset=utf-8".into(),
            path: "HEAD".into(),
            sha256: "a".repeat(64),
            byte_size: 16,
            kind: "mutable_pointer".into(),
        },
        pb::RegistryPublicationObjectInput {
            media_type: "application/octet-stream".into(),
            path: "objects/aa/0123456789abcdef0123456789abcdef012345".into(),
            sha256: "c".repeat(64),
            byte_size: 32,
            kind: "immutable".into(),
        },
    ];
    let manifest_digest =
        crate::service::publication_manifest::canonical_registry_publication_manifest_digest(
            &objects,
        )
        .unwrap();
    let begin_req = pb::BeginRegistryPublicationManifestRequest {
        registry: "mretry/main".into(),
        generation: "gen-retry-failed-sealed".into(),
        refs_digest: "b".repeat(64),
        default_commit: String::new(),
        parent_publication_id: String::new(),
        manifest_digest,
        object_count: 2,
    };

    let session = service
        .begin_registry_publication_manifest(Some(&auth), begin_req.clone())
        .await
        .unwrap();
    let chunk_digest =
        crate::service::publication_manifest::registry_publication_manifest_chunk_digest(&objects)
            .unwrap();
    service
        .append_registry_publication_manifest(
            Some(&auth),
            pb::AppendRegistryPublicationManifestRequest {
                publication_id: session.publication_id.clone(),
                lease_token: session.lease_token.clone(),
                chunk_index: 0,
                chunk_digest,
                objects,
            },
        )
        .await
        .unwrap();
    let initial_sealed = service
        .seal_registry_publication_manifest(
            Some(&auth),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: session.publication_id.clone(),
                lease_token: session.lease_token.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(initial_sealed.objects.len(), 2);

    // Fail the sealed publication, which deletes the manifest session row while
    // retaining admitted objects and frozen placements.
    db.fail_registry_publication(&session.publication_id, 10)
        .await
        .unwrap();
    assert!(
        db.registry_publication_manifest_session(&session.publication_id)
            .await
            .unwrap()
            .is_none()
    );

    // Retrying via BeginRegistryPublicationManifest auto-retries the failed
    // publication back to `preparing` and reconstructs the sealed session.
    let retried_session = service
        .begin_registry_publication_manifest(Some(&auth), begin_req)
        .await
        .unwrap();
    assert_eq!(retried_session.publication_id, session.publication_id);
    assert_eq!(retried_session.state, "sealed");
    assert!(retried_session.lease_token.is_empty());
    assert_eq!(retried_session.lease_expires_at, 0);
    assert_eq!(retried_session.object_count, 2);
    assert_eq!(retried_session.admitted_object_count, 2);

    let retried_pub = service
        .seal_registry_publication_manifest(
            Some(&auth),
            pb::SealRegistryPublicationManifestRequest {
                publication_id: retried_session.publication_id.clone(),
                lease_token: retried_session.lease_token,
            },
        )
        .await
        .unwrap();
    assert_eq!(retried_pub.publication_id, session.publication_id);
    assert_eq!(retried_pub.state, "preparing");
    assert_eq!(retried_pub.objects.len(), 2);

    // Pre-failure lease token remains permanently fenced.
    assert!(matches!(
        service
            .seal_registry_publication_manifest(
                Some(&auth),
                pb::SealRegistryPublicationManifestRequest {
                    publication_id: session.publication_id,
                    lease_token: session.lease_token,
                },
            )
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));
}

#[tokio::test]
async fn binary_cache_abort_upload_handles_uninitialized_and_possibly_completed() {
    let payload = b"cache-mp-completed-bytes".to_vec();
    let payload_size = i64::try_from(payload.len()).unwrap();
    let payload_hash = hex::encode(Sha256::digest(&payload));

    let (service, db, _lease, auth) = injected_service(
        vec![
            // Case 2: PossiblyCompleted + absent -> abort succeeds
            FetchBehavior::Missing,
            // Case 3: PossiblyCompleted + matching completed object -> settles completed
            FetchBehavior::Evidence {
                bytes: payload.clone(),
                strong_etag: "\"etag-cache-match\"".into(),
            },
            // Case 4: PossiblyCompleted + unexpected bytes -> fails closed
            FetchBehavior::Evidence {
                bytes: b"unexpected-cache-bytes".to_vec(),
                strong_etag: "\"etag-cache-bad\"".into(),
            },
        ],
        vec![
            // Case 1: uninitialized (no backend_upload_id -> writer fetched, abort_multipart skipped)
            WriteBehavior::Success,
            // Case 1b: in-flight create before expiry+skew (refuses early confirm)
            WriteBehavior::Success,
            // Case 1b retry: after create expiry+skew (confirms aborted cleanly)
            WriteBehavior::Success,
            // Case 2: PossiblyCompleted -> Missing
            WriteBehavior::AbortPossiblyCompleted,
            // Case 3: PossiblyCompleted -> matching bytes
            WriteBehavior::AbortPossiblyCompleted,
            // Case 4: PossiblyCompleted -> unexpected bytes
            WriteBehavior::AbortPossiblyCompleted,
        ],
    )
    .await;

    let org_id = db.create_org("cabort", "Cache Abort").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "cabort/cache",
            "Cache Abort",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "cabort-binding",
            &org.stable_id,
            "binary_cache",
            "r2",
            None,
            Some("cabort-bucket"),
            Some("cache"),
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
            surface: SurfaceTarget::BinaryCache(cache_id),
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
    db.fixture_backend()
        .execute(
            "UPDATE surface_placement_observations
             SET state = 'ready', completeness = 'complete'
             WHERE placement_id = ?1",
            &[aos_hub_db::value::Value::Int(placement.id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES (?1, 'write', 1, 'secret://write', 'valid', 1, 'w-fp', 'test', 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (?1, 'write', 1, 1)",
            &[aos_hub_db::value::Value::Int(binding_id)],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&aos_hub_db::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "rfp".into(),
            capability_fingerprint: "cfp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let ws = db.binding_write_state(binding_id).await.unwrap().unwrap();
    db.set_current_binding_write_revision(binding_id, rev.revision, ws.resource_version)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev.revision)
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO surface_write_authorities
               (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
                desired_binding_write_revision, desired_generation, observed_placement_id,
                observed_write_spec_version, observed_binding_write_revision,
                observed_generation, reconciliation_state, created_at, updated_at)
             VALUES ('auth-cabort', ?1, ?2, 1, ?3, 1, ?2, 1, ?3, 1, 'ready', 1, 1)",
            &[
                aos_hub_db::value::Value::Int(cache_id),
                aos_hub_db::value::Value::Int(placement.id),
                aos_hub_db::value::Value::Int(rev.revision),
            ],
        )
        .await
        .unwrap();
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();

    let seed_ticket =
        |ticket_id: &str, path: &str, backend_upload_id: Option<&str>, uploaded: i64| {
            let db = Arc::clone(&db);
            let ticket_id = ticket_id.to_string();
            let path = path.to_string();
            let backend_upload_id = backend_upload_id.map(str::to_owned);
            let payload_hash = payload_hash.clone();
            async move {
                let now = aos_hub_model::clock::now_unix_secs();
                db.fixture_backend()
                    .execute(
                        "UPDATE org_usage SET used_bytes = used_bytes + ?2 WHERE org_id = ?1",
                        &[
                            aos_hub_db::value::Value::Int(org_id),
                            aos_hub_db::value::Value::Int(payload_size),
                        ],
                    )
                    .await
                    .unwrap();
                db.fixture_backend()
                    .execute(
                        "INSERT INTO cache_write_tickets
                       (ticket_id, cache_id, object_key, declared_size, uploaded_size,
                        upload_kind, placement_id, placement_resource_version,
                        placement_write_spec_version, binding_id, binding_resource_version,
                        binding_write_revision, write_credential_purpose,
                        write_credential_generation, starting_inventory_generation,
                        backend_upload_id, intended_object_hash,
                        quota_org_id, quota_delta_bytes, quota_delta_objects, quota_state,
                        state, active_cache_slot, expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'multipart', ?6, ?7, 1, ?8, 1, ?9,
                             'write', 1, 1, ?10, ?11, ?12, ?4, 0, 'reserved',
                             'active', 1, ?13, ?14)",
                        &[
                            aos_hub_db::value::Value::Text(ticket_id.clone()),
                            aos_hub_db::value::Value::Int(cache_id),
                            aos_hub_db::value::Value::Text(path),
                            aos_hub_db::value::Value::Int(payload_size),
                            aos_hub_db::value::Value::Int(uploaded),
                            aos_hub_db::value::Value::Int(placement.id),
                            aos_hub_db::value::Value::Int(placement.resource_version),
                            aos_hub_db::value::Value::Int(binding_id),
                            aos_hub_db::value::Value::Int(rev.revision),
                            match backend_upload_id {
                                Some(id) => aos_hub_db::value::Value::Text(id),
                                None => aos_hub_db::value::Value::Null,
                            },
                            aos_hub_db::value::Value::Text(payload_hash.clone()),
                            aos_hub_db::value::Value::Int(org_id),
                            aos_hub_db::value::Value::Int(now + 300),
                            aos_hub_db::value::Value::Int(now),
                        ],
                    )
                    .await
                    .unwrap();
                if uploaded == payload_size {
                    db.fixture_backend()
                        .execute(
                            "INSERT INTO cache_write_ticket_parts
                           (ticket_id, part_number, admitted_size, body_digest, state, etag)
                         VALUES (?1, 1, ?2, ?3, 'confirmed', '\"part-1\"')",
                            &[
                                aos_hub_db::value::Value::Text(ticket_id),
                                aos_hub_db::value::Value::Int(payload_size),
                                aos_hub_db::value::Value::Text(payload_hash.clone()),
                            ],
                        )
                        .await
                        .unwrap();
                }
            }
        };

    // Case 1 (CACHE-39): uninitialized ticket (backend_upload_id = None) aborts cleanly.
    seed_ticket("cache-mp-uninit", "nar/uninit.nar.zst", None, 0).await;
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/uninit.nar.zst",
                "cache-mp-uninit"
            )
            .await,
        crate::service::SurfaceWriteOutcome::Created
    ));
    assert_eq!(
        db.cache_write_ticket("cache-mp-uninit")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // Case 1b (CACHE-38 / CACHE-39): uninitialized ticket with an in-flight
    // `create_multipart` request enters `aborting` and waits until signed-create
    // expiry + clock skew before confirming `aborted`.
    seed_ticket("cache-mp-creating", "nar/creating.nar.zst", None, 0).await;
    let now = aos_hub_model::clock::now_unix_secs();
    db.fixture_backend()
        .execute(
            "INSERT INTO cache_multipart_uploads
               (ticket_id, cache_id, placement_id, object_key, state,
                create_token, create_dispatched_at, create_expires_at,
                declared_size, created_at)
             VALUES ('cache-mp-creating', ?1, ?2, 'nar/creating.nar.zst', 'creating',
                     'tok-create', ?3, ?4, ?5, ?3)",
            &[
                aos_hub_db::value::Value::Int(cache_id),
                aos_hub_db::value::Value::Int(placement.id),
                aos_hub_db::value::Value::Int(now),
                aos_hub_db::value::Value::Int(now + 120),
                aos_hub_db::value::Value::Int(payload_size),
            ],
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/creating.nar.zst",
                "cache-mp-creating"
            )
            .await,
        crate::service::SurfaceWriteOutcome::NotWritable(_)
    ));
    assert_eq!(
        db.cache_multipart_upload("cache-mp-creating")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborting"
    );
    assert_eq!(
        db.cache_write_ticket("cache-mp-creating")
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );
    // Once create_expires_at + clock skew has elapsed, abort confirms cleanly.
    db.fixture_backend()
        .execute(
            "UPDATE cache_multipart_uploads
             SET create_expires_at = ?1
             WHERE ticket_id = 'cache-mp-creating'",
            &[aos_hub_db::value::Value::Int(
                now - aos_hub_db::db::CACHE_GC_CLOCK_SKEW_SECS - 1,
            )],
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/creating.nar.zst",
                "cache-mp-creating"
            )
            .await,
        crate::service::SurfaceWriteOutcome::Created
    ));
    assert_eq!(
        db.cache_multipart_upload("cache-mp-creating")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );
    assert_eq!(
        db.cache_write_ticket("cache-mp-creating")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // Case 2 (CACHE-40): PossiblyCompleted + absent -> settles aborted and refunds quota.
    seed_ticket(
        "cache-mp-absent",
        "nar/absent.nar.zst",
        Some("backend-absent"),
        0,
    )
    .await;
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/absent.nar.zst",
                "cache-mp-absent"
            )
            .await,
        crate::service::SurfaceWriteOutcome::Created
    ));
    assert_eq!(
        db.cache_write_ticket("cache-mp-absent")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );
    assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, 0);

    // Case 3 (CACHE-40 / NEW-CACHE-4): PossiblyCompleted + matching completed object
    // -> settles completed and retains org_usage charge instead of dropping uncatalogued bytes.
    seed_ticket(
        "cache-mp-settled",
        "nar/settled.nar.zst",
        Some("backend-settled"),
        payload_size,
    )
    .await;
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/settled.nar.zst",
                "cache-mp-settled"
            )
            .await,
        crate::service::SurfaceWriteOutcome::Created
    ));
    assert_eq!(
        db.cache_write_ticket("cache-mp-settled")
            .await
            .unwrap()
            .unwrap()
            .state,
        "completed"
    );
    assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, payload_size);

    // Case 4 (CACHE-40): PossiblyCompleted + unexpected bytes -> fails closed retaining fence.
    seed_ticket(
        "cache-mp-bad",
        "nar/bad.nar.zst",
        Some("backend-bad"),
        payload_size,
    )
    .await;
    assert!(matches!(
        service
            .abort_upload(
                Some(&auth),
                "cabort/cache",
                "nar/bad.nar.zst",
                "cache-mp-bad"
            )
            .await,
        crate::service::SurfaceWriteOutcome::NotWritable(_)
    ));
    assert_eq!(
        db.cache_write_ticket("cache-mp-bad")
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );
}

#[tokio::test]
async fn client_uploads_refuse_replication_tickets_and_missing_narinfo_dependencies() {
    let (service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let cache = db
        .binary_cache_by_slug("failure/cache")
        .await
        .unwrap()
        .unwrap();
    let placement = db
        .reconciled_surface_writer(SurfaceTarget::BinaryCache(cache.id))
        .await
        .unwrap();
    let now = aos_hub_model::clock::now_unix_secs();
    db.fixture_backend()
        .execute(
            "INSERT INTO binding_write_state
               (binding_id, current_write_revision, resource_version, updated_at)
             VALUES (?1, 1, 1, ?2)
             ON CONFLICT(binding_id) DO UPDATE SET current_write_revision = 1",
            &[
                aos_hub_db::value::Value::Int(placement.binding_id),
                aos_hub_db::value::Value::Int(now),
            ],
        )
        .await
        .unwrap();

    // Create a real active replication write ticket on the cache placement.
    let repl_ticket = db
        .begin_cache_replication_write_ticket(
            "repl:service-isolation-test",
            cache.id,
            placement.id,
            placement.resource_version,
            "nar/replicated.nar.zst",
            16,
            cache.org_id,
            16,
            0,
            now + 600,
            now,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();

    // CACHE-35: resolve_cache_upload_ticket must refuse replication tickets.
    let resolved = service
        .resolve_cache_upload_ticket(
            Some(&auth),
            &cache.slug,
            "nar/replicated.nar.zst",
            &repl_ticket.ticket_id,
            true,
        )
        .await;
    assert!(
        matches!(
            resolved,
            Err(crate::service::SurfaceWriteOutcome::NotWritable(_))
        ),
        "resolve_cache_upload_ticket must refuse replication write tickets"
    );

    // CACHE-35: upload_cache_object must refuse replication tickets.
    let encoded_path =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("nar/replicated.nar.zst");
    let upload_err = service
        .upload_cache_object(
            Some(&auth),
            &cache.stable_id,
            &repl_ticket.ticket_id,
            &encoded_path,
            b"0123456789abcdef",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(upload_err, RpcError::FailedPrecondition(_)),
        "upload_cache_object must refuse replication write tickets: {upload_err:?}"
    );

    // CACHE-35: write_cache_object with a replication ticket admission must refuse.
    let direct_outcome = service
        .write_cache_object(
            Some(&auth),
            &cache,
            "nar/replicated.nar.zst",
            b"0123456789abcdef",
            Some(repl_ticket.clone()),
        )
        .await;
    assert!(
        matches!(
            direct_outcome,
            crate::service::SurfaceWriteOutcome::NotWritable(_)
        ),
        "write_cache_object must refuse replication write tickets"
    );

    // CACHE-9 & CACHE-20: uploading a `.narinfo` whose NAR or References are absent must fail.
    let missing_nar_body = "\
StorePath: /nix/store/0000000000000000000000000000009a-pkg\n\
URL: nar/missing-on-placement.nar.zst\n\
Compression: zstd\n\
FileHash: sha256:aaa\n\
FileSize: 10\n\
NarHash: sha256:bbb\n\
NarSize: 20\n\
References: 0000000000000000000000000000009b-dep\n";
    let narinfo_outcome = service
        .write_cache_object_authorized(
            &cache,
            "0000000000000000000000000000009a.narinfo",
            missing_nar_body.as_bytes(),
            None,
        )
        .await;
    assert!(
        !matches!(
            narinfo_outcome,
            crate::service::SurfaceWriteOutcome::Created
                | crate::service::SurfaceWriteOutcome::Overwritten
        ),
        "narinfo upload must fail when declared NAR or referenced narinfo is missing on placement: {narinfo_outcome:?}"
    );
}

#[tokio::test]
async fn mutable_pointer_possibly_completed_abort_settles_completed_aborted_or_fails_closed() {
    let parent_body = b"ref: refs/heads/old\n".to_vec();
    let parent_hash = hex::encode(Sha256::digest(&parent_body));
    let parent_size = i64::try_from(parent_body.len()).unwrap();

    let target_body = b"ref: refs/heads/main\n".to_vec();
    let target_hash = hex::encode(Sha256::digest(&target_body));
    let target_size = i64::try_from(target_body.len()).unwrap();

    let rogue_body = b"ref: refs/heads/unexpected\n".to_vec();

    let (service, db, _lease, auth) = injected_service(
        vec![
            // Upload 1: PossiblyCompleted -> readback sees parent head -> settles aborted
            FetchBehavior::Evidence {
                bytes: parent_body.clone(),
                strong_etag: "\"etag-parent\"".into(),
            },
            // Upload 2: PossiblyCompleted -> readback sees new target bytes -> settles completed
            FetchBehavior::Evidence {
                bytes: target_body.clone(),
                strong_etag: "\"etag-target\"".into(),
            },
            // Upload 3: PossiblyCompleted -> readback sees unexpected bytes -> fails closed
            FetchBehavior::Evidence {
                bytes: rogue_body,
                strong_etag: "\"etag-rogue\"".into(),
            },
        ],
        vec![
            WriteBehavior::AbortPossiblyCompleted,
            WriteBehavior::AbortPossiblyCompleted,
            WriteBehavior::AbortPossiblyCompleted,
        ],
    )
    .await;

    let org_id = db.create_org("mpptr", "Mutable Pointer Org").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "mpptr-binding",
            &org.stable_id,
            "registry",
            "r2",
            None,
            Some("mpptr"),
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
    let now = aos_hub_model::clock::now_unix_secs();

    // Seed an already-ready parent publication with `HEAD` = parent_body.
    let parent_pub = "mpptrparentpub00000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: parent_pub.into(),
        registry_id,
        generation: "parent-gen".into(),
        manifest_digest: "1".repeat(64),
        refs_digest: "2".repeat(64),
        default_commit: Some("3".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: parent_pub.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: now - 120,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        parent_pub,
        &[aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: parent_hash.clone(),
            expected_size: parent_size,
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
    db.record_registry_publication_object_presence(
        parent_pub,
        head_obj.id,
        placement.id,
        &parent_hash,
        parent_size,
        Some("\"etag-parent\""),
        now - 110,
    )
    .await
    .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications SET state = 'ready', completed_at = ?1 WHERE publication_id = ?2",
            &[
                aos_hub_db::value::Value::Int(now - 100),
                aos_hub_db::value::Value::Text(parent_pub.into()),
            ],
        )
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO registry_publication_state (registry_id, current_publication_id, next_ordinal, resource_version, updated_at)
             VALUES (?1, ?2, 2, 1, ?3)
             ON CONFLICT(registry_id) DO UPDATE SET
               current_publication_id = excluded.current_publication_id,
               next_ordinal = excluded.next_ordinal,
               updated_at = excluded.updated_at",
            &[
                aos_hub_db::value::Value::Int(registry_id),
                aos_hub_db::value::Value::Text(parent_pub.into()),
                aos_hub_db::value::Value::Int(now - 100),
            ],
        )
        .await
        .unwrap();

    // Begin child publication advancing `HEAD` to `target_body`.
    let child_pub = "mpptrchildpub000000000000000000002";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: child_pub.into(),
        registry_id,
        generation: "child-gen".into(),
        manifest_digest: "4".repeat(64),
        refs_digest: "5".repeat(64),
        default_commit: Some("6".repeat(64)),
        parent_publication_id: Some(parent_pub.into()),
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: child_pub.into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: now - 30,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        child_pub,
        &[aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: target_hash.clone(),
            expected_size: target_size,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE registry_publications SET state = 'writing_pointers' WHERE publication_id = ?1",
            &[aos_hub_db::value::Value::Text(child_pub.into())],
        )
        .await
        .unwrap();

    let seed_upload = |upload_id: &'static str| {
        let db = Arc::clone(&db);
        let p_id = placement.id;
        let p_ver = placement.resource_version;
        let obj_id = head_obj.id;
        async move {
            db.fixture_backend()
                .execute(
                    "INSERT INTO registry_publication_multipart_uploads
                       (upload_id, publication_id, registry_id, surface_object_id,
                        state, active_object_slot, expires_at, created_at)
                     VALUES (?1, ?2, ?3, ?4, 'active', 1, ?5, ?6)",
                    &[
                        aos_hub_db::value::Value::Text(upload_id.into()),
                        aos_hub_db::value::Value::Text(child_pub.into()),
                        aos_hub_db::value::Value::Int(registry_id),
                        aos_hub_db::value::Value::Int(obj_id),
                        aos_hub_db::value::Value::Int(now + 3600),
                        aos_hub_db::value::Value::Int(now - 20),
                    ],
                )
                .await
                .unwrap();
            db.fixture_backend()
                .execute(
                    "INSERT INTO registry_publication_multipart_backends
                       (upload_id, placement_id, placement_resource_version,
                        backend_upload_id, state)
                     VALUES (?1, ?2, ?3, ?4, 'ready')",
                    &[
                        aos_hub_db::value::Value::Text(upload_id.into()),
                        aos_hub_db::value::Value::Int(p_id),
                        aos_hub_db::value::Value::Int(p_ver),
                        aos_hub_db::value::Value::Text(format!("backend-{upload_id}")),
                    ],
                )
                .await
                .unwrap();
            db.registry_publication_multipart_upload(upload_id)
                .await
                .unwrap()
                .unwrap()
        }
    };

    // Case 1: PossiblyCompleted + parent head still intact -> settles cleanly as aborted.
    let parent_intact = seed_upload("mp-ptr-parent-intact").await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), parent_intact)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-ptr-parent-intact")
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // Case 2: PossiblyCompleted + new target bytes materialized -> verifies
    // pointer fence, records presence, and settles cleanly as completed.
    let landed = seed_upload("mp-ptr-landed").await;
    service
        .abort_registry_publication_multipart_record(Some(&auth), landed)
        .await
        .unwrap();
    assert_eq!(
        db.registry_publication_multipart_upload("mp-ptr-landed")
            .await
            .unwrap()
            .unwrap()
            .state,
        "completed"
    );
    let recorded_hash: Option<String> = db
        .fixture_backend()
        .query_opt(
            "SELECT observed_hash FROM registry_publication_object_evidence
             WHERE publication_id = ?1 AND surface_object_id = ?2 AND placement_id = ?3",
            &[
                aos_hub_db::value::Value::Text(child_pub.into()),
                aos_hub_db::value::Value::Int(head_obj.id),
                aos_hub_db::value::Value::Int(placement.id),
            ],
        )
        .await
        .unwrap()
        .map(|row| row.get(0).unwrap());
    assert_eq!(recorded_hash.as_deref(), Some(target_hash.as_str()));

    // Case 3: PossiblyCompleted + unrelated unexpected bytes -> fails closed.
    let unexpected = seed_upload("mp-ptr-unexpected").await;
    let err = service
        .abort_registry_publication_multipart_record(Some(&auth), unexpected)
        .await
        .unwrap_err();
    assert!(matches!(err, RpcError::FailedPrecondition(_)));
    assert_eq!(
        db.registry_publication_multipart_upload("mp-ptr-unexpected")
            .await
            .unwrap()
            .unwrap()
            .state,
        "active"
    );
}
