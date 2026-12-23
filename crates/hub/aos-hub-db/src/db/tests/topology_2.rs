//! Topology regression cases and contract checks.

use super::*;

#[tokio::test]
async fn topology_v34_opens_and_rejects_xor_and_location_collisions() {
    let db = Database::open_in_memory().await.unwrap();
    let version: i64 = db
        .backend
        .query_opt("SELECT version FROM schema_version", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(version, MIGRATIONS.len() as i64);

    let org = db.create_org("topology", "Topology").await.unwrap();
    let binding = create_test_binding(&db, org, "placement", "/tmp/topology").await;
    let registry = db
        .create_managed_registry(org, "", "registry", "public", &[], false)
        .await
        .unwrap();
    let cache = db
        .create_binary_cache(
            Some(org),
            "topology-cache",
            "Topology cache",
            "public",
            10,
            "zstd",
            true,
        )
        .await
        .unwrap();

    let raw_xor = db
        .backend
        .execute(
            "INSERT INTO surface_placements (registry_id, cache_id, name,
                binding_id, prefix, kind, desired_state,
                desired_read_enabled, read_order, created_at, updated_at)
             VALUES (?1, ?2, 'invalid-xor', ?3, 'invalid-xor', 'complete',
                'active', 1, 0, ?4, ?4)",
            &vals![registry, cache, binding, unix_now()],
        )
        .await;
    assert!(
        raw_xor.is_err(),
        "database CHECK must reject a dual-surface row"
    );

    let mut first = topology_placement(SurfaceTarget::Registry(registry), "one", "same", 0);
    first.binding_id = binding;
    let first = db.create_surface_placement(&first).await.unwrap();
    let first = db
        .observe_surface_placement(first.id, "ready", "complete", 1)
        .await
        .unwrap();
    let mut duplicate_name =
        topology_placement(SurfaceTarget::Registry(registry), "one", "different", 1);
    duplicate_name.binding_id = binding;
    let error = db
        .create_surface_placement(&duplicate_name)
        .await
        .unwrap_err();
    assert_eq!(
        surface_placement_create_failure(&error).map(SurfacePlacementCreateFailure::kind),
        Some(SurfacePlacementCreateFailureKind::AlreadyExists)
    );
    let mut collision = topology_placement(SurfaceTarget::BinaryCache(cache), "two", "same", 1);
    collision.binding_id = binding;
    let error = db.create_surface_placement(&collision).await.unwrap_err();
    assert_eq!(
        surface_placement_create_failure(&error).map(SurfacePlacementCreateFailure::kind),
        Some(SurfacePlacementCreateFailureKind::Conflict),
        "physical-location aliases require a future reviewed equivalence workflow"
    );

    let mut second = topology_placement(
        SurfaceTarget::Registry(registry),
        "second-complete",
        "second-complete",
        3,
    );
    second.binding_id = binding;
    db.create_surface_placement(&second).await.unwrap();

    let write_generation =
        create_valid_write_credential(&db, binding, "secret://binding/write/v1").await;
    let revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding,
            write_credential_generation: write_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "binding-write-v1".to_string(),
            capability_fingerprint: "writes-and-conditional-writes".to_string(),
        })
        .await
        .unwrap();
    let revision_retry = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding,
            write_credential_generation: write_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "binding-write-v1".to_string(),
            capability_fingerprint: "writes-and-conditional-writes".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(revision_retry, revision);
    db.observe_binding_write_revision(binding, revision.revision, "valid", None, None)
        .await
        .unwrap();
    let binding_write_state = db.binding_write_state(binding).await.unwrap().unwrap();
    let binding_write_state = db
        .set_current_binding_write_revision(
            binding,
            revision.revision,
            binding_write_state.resource_version,
        )
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(first.id, revision.revision)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(first.id, revision.revision)
        .await
        .unwrap();
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry),
            "authority-registry-v1",
            first.id,
            first.resource_version,
            first.write_spec_version,
            revision.revision,
        )
        .await
        .unwrap();
    let authority_retry = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry),
            "authority-registry-v1",
            first.id,
            first.resource_version,
            first.write_spec_version,
            revision.revision,
        )
        .await
        .unwrap();
    assert_eq!(authority_retry, authority);
    assert_eq!(authority.observed_placement_id, Some(first.id));
    assert!(
        db.surface_placement(first.id)
            .await
            .unwrap()
            .unwrap()
            .effective_write_enabled
    );

    let rotated_generation =
        create_valid_write_credential(&db, binding, "secret://binding/write/v2").await;
    let rotated_revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding,
            write_credential_generation: rotated_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "binding-write-v2".to_string(),
            capability_fingerprint: "writes-and-conditional-writes".to_string(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding, rotated_revision.revision, "valid", None, None)
        .await
        .unwrap();
    let binding_write_state = db
        .set_current_binding_write_revision(
            binding,
            rotated_revision.revision,
            binding_write_state.resource_version,
        )
        .await
        .unwrap();
    assert_eq!(
        binding_write_state.current_write_revision,
        Some(rotated_revision.revision)
    );
    db.bind_surface_placement_write_capability(first.id, rotated_revision.revision)
        .await
        .unwrap();
    let pending = db
        .request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            first.id,
            first.id,
            first.write_spec_version,
            rotated_revision.revision,
        )
        .await
        .unwrap();
    assert_eq!(pending.reconciliation_state, "pending");
    assert_eq!(
        db.pending_surface_write_authorities(1).await.unwrap(),
        vec![pending.clone()]
    );
    assert!(
        !db.surface_placement(first.id)
            .await
            .unwrap()
            .unwrap()
            .effective_write_enabled
    );
    let cancelled = db
        .cancel_surface_write_promotion(pending.id, pending.resource_version)
        .await
        .unwrap();
    assert_eq!(cancelled.desired_binding_write_revision, revision.revision);
    let restored = db
        .confirm_surface_write_authority(
            cancelled.id,
            cancelled.resource_version,
            cancelled.desired_generation,
        )
        .await
        .unwrap();
    assert!(
        db.pending_surface_write_authorities(1)
            .await
            .unwrap()
            .is_empty()
    );
    let _pending = db
        .request_surface_write_promotion(
            restored.id,
            &restored.incarnation_id,
            restored.resource_version,
            first.id,
            first.id,
            first.write_spec_version,
            rotated_revision.revision,
        )
        .await
        .unwrap();
    assert!(
        db.retire_binding_write_revision(binding, revision.revision)
            .await
            .is_err()
    );
    let pending = db.pending_surface_write_authorities(1).await.unwrap();
    assert_eq!(pending.len(), 1);
    for authority in pending {
        db.confirm_surface_write_authority(
            authority.id,
            authority.resource_version,
            authority.desired_generation,
        )
        .await
        .unwrap();
    }
    let rotated = db
        .surface_write_authority_by_id(authority.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rotated.observed_binding_write_revision,
        Some(rotated_revision.revision)
    );
    assert!(
        db.retire_binding_write_revision(binding, revision.revision)
            .await
            .unwrap()
    );
    assert!(
        !db.remove_surface_write_authority(
            rotated.id,
            &rotated.incarnation_id,
            rotated.resource_version,
            rotated.observed_generation.unwrap() + 1,
        )
        .await
        .unwrap()
    );
    assert!(
        db.remove_surface_write_authority(
            rotated.id,
            &rotated.incarnation_id,
            rotated.resource_version,
            rotated.observed_generation.unwrap(),
        )
        .await
        .unwrap()
    );
    let replacement = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry),
            "authority-registry-replacement",
            first.id,
            first.resource_version,
            first.write_spec_version,
            rotated_revision.revision,
        )
        .await
        .unwrap();
    assert!(
        !db.remove_surface_write_authority(
            rotated.id,
            &rotated.incarnation_id,
            rotated.resource_version,
            rotated.observed_generation.unwrap(),
        )
        .await
        .unwrap()
    );
    assert_eq!(
        db.surface_write_authority(SurfaceTarget::Registry(registry))
            .await
            .unwrap()
            .unwrap()
            .incarnation_id,
        replacement.incarnation_id
    );
    assert!(
        db.remove_surface_write_authority(
            replacement.id,
            &replacement.incarnation_id,
            replacement.resource_version,
            replacement.observed_generation.unwrap(),
        )
        .await
        .unwrap()
    );
    assert!(
        !db.surface_placement(first.id)
            .await
            .unwrap()
            .unwrap()
            .effective_write_enabled
    );
    let drained = db
        .update_surface_placement(
            first.id,
            &UpdateSurfacePlacementSpec {
                expected_version: first.resource_version,
                desired_state: "draining".to_string(),
                desired_read_enabled: false,
                read_order: first.read_order,
            },
        )
        .await
        .unwrap();
    assert_eq!(drained.desired_state, "draining");
    assert_eq!(drained.write_spec_version, first.write_spec_version + 1);
    assert!(
        db.create_surface_write_authority(
            SurfaceTarget::Registry(registry),
            "authority-registry-v2",
            first.id,
            first.resource_version,
            first.write_spec_version,
            rotated_revision.revision,
        )
        .await
        .is_err()
    );

    let mut conditional = topology_placement(
        SurfaceTarget::BinaryCache(cache),
        "conditional-writer",
        "conditional-writer",
        4,
    );
    conditional.binding_id = binding;
    conditional.requires_conditional_writes = true;
    let conditional = db.create_surface_placement(&conditional).await.unwrap();
    let conditional = db
        .observe_surface_placement(conditional.id, "ready", "complete", 1)
        .await
        .unwrap();
    let ordinary_generation =
        create_valid_write_credential(&db, binding, "secret://binding/write/v3").await;
    let ordinary_only = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding,
            write_credential_generation: ordinary_generation,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "binding-write-ordinary".to_string(),
            capability_fingerprint: "ordinary-writes".to_string(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding, ordinary_only.revision, "valid", None, None)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(conditional.id, ordinary_only.revision)
        .await
        .unwrap();
    assert!(
        db.create_surface_write_authority(
            SurfaceTarget::BinaryCache(cache),
            "authority-cache-v1",
            conditional.id,
            conditional.resource_version,
            conditional.write_spec_version,
            ordinary_only.revision,
        )
        .await
        .is_err()
    );

    let mut invalid_shard = topology_placement(
        SurfaceTarget::BinaryCache(cache),
        "invalid-shard",
        "invalid-shard",
        5,
    );
    invalid_shard.binding_id = binding;
    invalid_shard.kind = "shard".to_string();
    for range in [
        None,
        Some(SurfacePlacementHashRange { start: -1, end: 1 }),
        Some(SurfacePlacementHashRange { start: 1, end: 1 }),
        Some(SurfacePlacementHashRange {
            start: 0,
            end: 65_537,
        }),
    ] {
        invalid_shard.hash_range = range;
        let error = db
            .create_surface_placement(&invalid_shard)
            .await
            .unwrap_err();
        assert_eq!(
            surface_placement_create_failure(&error).map(SurfacePlacementCreateFailure::kind),
            Some(SurfacePlacementCreateFailureKind::InvalidArgument)
        );
    }
    invalid_shard.kind = "complete".to_string();
    invalid_shard.hash_range = Some(SurfacePlacementHashRange { start: 0, end: 1 });
    let error = db
        .create_surface_placement(&invalid_shard)
        .await
        .unwrap_err();
    assert_eq!(
        surface_placement_create_failure(&error).map(SurfacePlacementCreateFailure::kind),
        Some(SurfacePlacementCreateFailureKind::InvalidArgument)
    );

    let mut invalid = second.clone();
    invalid.name = "invalid-kind".to_string();
    invalid.prefix = "invalid-kind".to_string();
    invalid.kind = "writer".to_string();
    let error = db.create_surface_placement(&invalid).await.unwrap_err();
    assert_eq!(
        surface_placement_create_failure(&error).map(SurfacePlacementCreateFailure::kind),
        Some(SurfacePlacementCreateFailureKind::InvalidArgument)
    );

    db.backend
        .execute(
            "CREATE TRIGGER reject_placement_infrastructure
                 BEFORE INSERT ON surface_placements
                 BEGIN SELECT RAISE(ABORT, 'injected infrastructure failure'); END",
            &[],
        )
        .await
        .unwrap();
    let mut infrastructure = second;
    infrastructure.name = "infrastructure-error".to_string();
    infrastructure.prefix = "infrastructure-error".to_string();
    let error = db
        .create_surface_placement(&infrastructure)
        .await
        .unwrap_err();
    assert!(
        surface_placement_create_failure(&error).is_none(),
        "infrastructure failures must remain unclassified and internal"
    );
}

#[tokio::test]
async fn topology_orders_named_placements_and_rejects_stale_versions() {
    let db = Database::open_in_memory().await.unwrap();
    let org = db.create_org("ordered", "Ordered").await.unwrap();
    let binding = create_test_binding(&db, org, "ordered", "/tmp/ordered").await;
    let registry = db
        .create_managed_registry(org, "", "registry", "public", &[], false)
        .await
        .unwrap();
    for (name, prefix, order) in [
        ("zeta", "zeta", 0),
        ("alpha", "alpha", 0),
        ("middle", "middle", 1),
    ] {
        let mut input = topology_placement(SurfaceTarget::Registry(registry), name, prefix, order);
        input.binding_id = binding;
        db.create_surface_placement(&input).await.unwrap();
    }
    for (name, prefix) in [("binding-root", ""), ("alpha-child", "alpha/child")] {
        let mut conflicting =
            topology_placement(SurfaceTarget::Registry(registry), name, prefix, 2);
        conflicting.binding_id = binding;
        assert!(db.create_surface_placement(&conflicting).await.is_err());
    }
    let placements = db
        .list_surface_placements(SurfaceTarget::Registry(registry))
        .await
        .unwrap();
    assert_eq!(
        placements
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["alpha", "zeta", "middle"]
    );
    assert!(
        db.assert_registry_index_mutation_source(registry, Some(placements[1].id))
            .await
            .is_err(),
        "a replica without reconciled authority cannot replace retention roots"
    );
    let selected = &placements[0];
    let update = UpdateSurfacePlacementSpec {
        expected_version: selected.resource_version,
        desired_state: selected.desired_state.clone(),
        desired_read_enabled: selected.desired_read_enabled,
        read_order: selected.read_order,
    };
    let updated = db
        .update_surface_placement(selected.id, &update)
        .await
        .unwrap();
    assert_eq!(updated.resource_version, selected.resource_version + 1);
    assert!(
        db.update_surface_placement(selected.id, &update)
            .await
            .is_err()
    );

    let owner = db.org_by_id(org).await.unwrap().unwrap();
    let binding = db.binding(binding).await.unwrap().unwrap();
    let defaults = db
        .set_stable_topology_defaults(
            "organization",
            Some(org),
            &owner.stable_id,
            Some(&binding.stable_id),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(
        db.set_stable_topology_defaults(
            "organization",
            Some(org),
            &owner.stable_id,
            Some(&binding.stable_id),
            None,
            None,
            None,
            None,
            None,
            Some(defaults.resource_version + 1),
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn public_route_admission_enforces_surface_visibility() {
    use sha2::{Digest as _, Sha256};

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("ker3-org", "KER-3 Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:ker3-boundary",
    )
    .await
    .unwrap();
    let binding_id = create_test_binding(&db, org_id, "ker3", "/tmp/ker3").await;
    let private_reg = db
        .create_managed_registry(org_id, "", "priv-reg", "private", &[], false)
        .await
        .unwrap();
    let public_reg = db
        .create_managed_registry(org_id, "", "pub-reg", "public", &[], false)
        .await
        .unwrap();
    let private_cache = db
        .create_binary_cache(
            Some(org_id),
            "priv-cache",
            "Private Cache",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let public_cache = db
        .create_binary_cache(
            Some(org_id),
            "pub-cache",
            "Public Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();

    let priv_reg_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(private_reg),
            name: "primary".into(),
            binding_id,
            prefix: "priv-reg".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let pub_reg_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(public_reg),
            name: "primary".into(),
            binding_id,
            prefix: "pub-reg".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let priv_cache_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(private_cache),
            name: "primary".into(),
            binding_id,
            prefix: "priv-cache".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let pub_cache_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(public_cache),
            name: "primary".into(),
            binding_id,
            prefix: "pub-cache".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();

    let domain = db
        .create_delivery_domain(
            &org.stable_id,
            Some(org_id),
            "ker3.example.test",
            "plan:ker3-domain",
        )
        .await
        .unwrap();
    db.create_endpoint(
        "endpoint:ker3",
        &org.stable_id,
        Some(org_id),
        "https",
        &EndpointHostInput::Domain(domain.stable_id),
        443,
        "instance:public",
        &EndpointRevisionSpec {
            boundary_revision: 1,
            ingress_kind: "hub".into(),
            listener_configuration: "listener:ker3".into(),
            tls_configuration: "{\"provider\":\"external\",\"certificate_ref\":\"secret:test\",\"require_client_certificate\":false}".into(),
            probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".into(),
        },
        None,
        "test",
        "request:endpoint-ker3",
    )
    .await
    .unwrap();

    let access_policy_json = |kind: &str| format!(r#"{{"kind":"{kind}"}}"#);
    let make_spec = |base_path: &str,
                     access_policy_kind: &str,
                     placement_id: i64,
                     serves_cache: bool,
                     enabled: bool| RouteSpec {
        consumer_scope_key: org.stable_id.clone(),
        endpoint_id: "endpoint:ker3".into(),
        endpoint_generation: 1,
        endpoint_ingress_kind: "hub".into(),
        base_path: base_path.into(),
        mode: "hub_proxy".into(),
        access_policy_kind: access_policy_kind.into(),
        access_policy_json: access_policy_json(access_policy_kind),
        access_policy_digest: hex::encode(Sha256::digest(access_policy_json(access_policy_kind))),
        access_boundary_id: None,
        access_boundary_revision: None,
        external_provider_kind: None,
        external_provider_resource_id: None,
        external_provider_revision: None,
        gateway_id: None,
        gateway_generation: None,
        target_binding_id: None,
        gateway_client_base_path: None,
        target_placement_prefix: None,
        placement_id: Some(placement_id),
        placement_policy_revision_id: None,
        serves_git: !serves_cache,
        serves_cache,
        serves_web: false,
        serves_oci: false,
        enabled,
    };

    // Creating an enabled public route on a private registry or cache fails.
    let digest1 = [1_u8; 32];
    let err = db
        .create_route(
            "route:priv-reg-public",
            SurfaceTarget::Registry(private_reg),
            &make_spec(
                "/priv-reg-pub",
                "public",
                priv_reg_placement.id,
                false,
                true,
            ),
            "https://ker3.example.test/priv-reg-pub",
            1,
            &digest1,
            &[(1, digest1.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("public surface"),
        "expected public-surface rejection, got: {err:#}"
    );

    let digest2 = [2_u8; 32];
    let err = db
        .create_route(
            "route:priv-cache-public",
            SurfaceTarget::BinaryCache(private_cache),
            &make_spec(
                "/priv-cache-pub",
                "public",
                priv_cache_placement.id,
                true,
                true,
            ),
            "https://ker3.example.test/priv-cache-pub",
            1,
            &digest2,
            &[(1, digest2.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("public surface"),
        "expected public-surface rejection, got: {err:#}"
    );

    // Creating a disabled public route on a private surface succeeds, but
    // enabling it via update_route is refused.
    let digest3 = [3_u8; 32];
    let disabled_route = db
        .create_route(
            "route:priv-reg-disabled",
            SurfaceTarget::Registry(private_reg),
            &make_spec(
                "/priv-reg-disabled",
                "public",
                priv_reg_placement.id,
                false,
                false,
            ),
            "https://ker3.example.test/priv-reg-disabled",
            1,
            &digest3,
            &[(1, digest3.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap();
    let err = db
        .update_route(
            &disabled_route.id,
            &make_spec(
                "/priv-reg-disabled",
                "public",
                priv_reg_placement.id,
                false,
                true,
            ),
            "https://ker3.example.test/priv-reg-disabled",
            disabled_route.resource_version,
            "test",
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("public surface"),
        "expected public-surface rejection on enable, got: {err:#}"
    );

    // Creating an enabled hub_auth route on a private surface succeeds.
    let digest4 = [4_u8; 32];
    db.create_route(
        "route:priv-reg-hub-auth",
        SurfaceTarget::Registry(private_reg),
        &make_spec(
            "/priv-reg-auth",
            "hub_auth",
            priv_reg_placement.id,
            false,
            true,
        ),
        "https://ker3.example.test/priv-reg-auth",
        1,
        &digest4,
        &[(1, digest4.to_vec())],
        None,
        "test",
    )
    .await
    .unwrap();

    // Narrowing a public registry or cache to private is refused while an
    // enabled public route exists, and succeeds once the route is disabled.
    let digest5 = [5_u8; 32];
    let pub_reg_route = db
        .create_route(
            "route:pub-reg-public",
            SurfaceTarget::Registry(public_reg),
            &make_spec("/pub-reg", "public", pub_reg_placement.id, false, true),
            "https://ker3.example.test/pub-reg",
            1,
            &digest5,
            &[(1, digest5.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap();
    let reg_before = db.registry_by_id(public_reg).await.unwrap().unwrap();
    assert!(
        !db.apply_registry_configuration_change(
            public_reg,
            reg_before.resource_version,
            "private",
            &reg_before.crawl_policy,
            None,
            &reg_before.trust_keys,
            "change:ker3-blocked",
            "user",
            None,
            "operator",
        )
        .await
        .unwrap()
    );
    db.update_route(
        &pub_reg_route.id,
        &make_spec("/pub-reg", "public", pub_reg_placement.id, false, false),
        "https://ker3.example.test/pub-reg",
        pub_reg_route.resource_version,
        "test",
    )
    .await
    .unwrap();

    // Changing who may use a route replaces its access policy digest, which
    // the route head references.
    let disabled = db.route(&pub_reg_route.id).await.unwrap().unwrap();
    let signed_in = db
        .update_route(
            &disabled.id,
            &make_spec("/pub-reg", "hub_auth", pub_reg_placement.id, false, false),
            "https://ker3.example.test/pub-reg",
            disabled.resource_version,
            "test",
        )
        .await
        .unwrap();
    let row = db
        .backend
        .query_opt(
            "SELECT access_policy_digest FROM route_heads WHERE route_id = ?1",
            &vals![signed_in.id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.get::<String>(0).unwrap(),
        hex::encode(Sha256::digest(access_policy_json("hub_auth")))
    );
    assert!(
        db.apply_registry_configuration_change(
            public_reg,
            reg_before.resource_version,
            "private",
            &reg_before.crawl_policy,
            None,
            &reg_before.trust_keys,
            "change:ker3-allowed",
            "user",
            None,
            "operator",
        )
        .await
        .unwrap()
    );

    let digest6 = [6_u8; 32];
    let pub_cache_route = db
        .create_route(
            "route:pub-cache-public",
            SurfaceTarget::BinaryCache(public_cache),
            &make_spec("/pub-cache", "public", pub_cache_placement.id, true, true),
            "https://ker3.example.test/pub-cache",
            1,
            &digest6,
            &[(1, digest6.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap();
    let cache_before = db.binary_cache_by_id(public_cache).await.unwrap().unwrap();
    assert!(
        !db.update_binary_cache_identity(
            public_cache,
            cache_before.resource_version,
            &cache_before.name,
            "private",
            cache_before.priority,
            &cache_before.compression,
            cache_before.want_mass_query,
        )
        .await
        .unwrap()
    );
    db.update_route(
        &pub_cache_route.id,
        &make_spec("/pub-cache", "public", pub_cache_placement.id, true, false),
        "https://ker3.example.test/pub-cache",
        pub_cache_route.resource_version,
        "test",
    )
    .await
    .unwrap();
    assert!(
        db.update_binary_cache_identity(
            public_cache,
            cache_before.resource_version,
            &cache_before.name,
            "private",
            cache_before.priority,
            &cache_before.compression,
            cache_before.want_mass_query,
        )
        .await
        .unwrap()
    );
}

#[tokio::test]
async fn topology_plan_apply_fences_in_flight_reentry_and_mismatched_completion_key() {
    let db = Database::open_in_memory().await.unwrap();
    let plan_id = "plan:ctl2-ctl5-fence";
    db.create_topology_plan(&NewTopologyPlan {
        plan_id: plan_id.to_owned(),
        plan_kind: "create_route".to_owned(),
        actor_kind: "system".to_owned(),
        actor_id: None,
        actor_incarnation: None,
        actor_label: "system:test".to_owned(),
        scope: "instance".to_owned(),
        input_versions_json: "{}".to_owned(),
        effects_json: "[]".to_owned(),
        warnings_json: "[]".to_owned(),
        confirmation_hash: Some("hash-1".to_owned()),
        request_idempotency_key: Some("plan-req-1".to_owned()),
        expires_at: unix_now() + 300,
    })
    .await
    .unwrap();

    // Completing an unreserved plan must fail.
    assert!(
        db.complete_topology_plan_apply(plan_id, "apply-key-1", "{\"ok\":true}", unix_now())
            .await
            .is_err()
    );

    // First reservation succeeds.
    db.begin_topology_plan_apply(plan_id, "apply-key-1")
        .await
        .unwrap();

    // Re-entrant reservation of the same key while in flight must fail rather than double-mutate.
    let reentry = db
        .begin_topology_plan_apply(plan_id, "apply-key-1")
        .await
        .expect_err("re-entrant in-flight reservation must fail");
    assert!(format!("{reentry:#}").contains("already in flight"));

    // Reservation with a different key must also fail.
    assert!(
        db.begin_topology_plan_apply(plan_id, "apply-key-2")
            .await
            .is_err()
    );

    // Stale caller with a different key cannot finalize a plan reserved under `apply-key-1`.
    assert!(
        db.complete_topology_plan_apply(plan_id, "apply-key-2", "{\"ok\":false}", unix_now())
            .await
            .is_err()
    );
    let still_open = db.topology_plan(plan_id).await.unwrap().unwrap();
    assert!(still_open.applied_at.is_none());
    assert_eq!(
        still_open.apply_idempotency_key.as_deref(),
        Some("apply-key-1")
    );

    // Matching key finalizes the plan cleanly, and exact replay succeeds idempotently.
    let applied_at = unix_now();
    db.complete_topology_plan_apply(plan_id, "apply-key-1", "{\"ok\":true}", applied_at)
        .await
        .unwrap();
    db.complete_topology_plan_apply(plan_id, "apply-key-1", "{\"ok\":true}", applied_at + 1)
        .await
        .unwrap();
    assert!(
        db.complete_topology_plan_apply(plan_id, "apply-key-1", "{\"ok\":false}", applied_at + 2)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn expired_topology_plan_refused_in_sql_begin_and_complete() {
    let db = Database::open_in_memory().await.unwrap();
    let now = unix_now();

    // 1. An already-expired plan cannot be reserved via `begin_topology_plan_apply`.
    db.create_topology_plan(&NewTopologyPlan {
        plan_id: "plan-expired-begin".to_string(),
        plan_kind: "update_registry".to_string(),
        actor_kind: "system".to_string(),
        actor_id: None,
        actor_label: "tester".to_string(),
        actor_incarnation: None,
        scope: "instance".to_string(),
        input_versions_json: "{}".to_string(),
        effects_json: "[]".to_string(),
        warnings_json: "[]".to_string(),
        confirmation_hash: None,
        request_idempotency_key: None,
        expires_at: now + 60,
    })
    .await
    .unwrap();
    db.backend
        .execute(
            "UPDATE topology_plans SET created_at = ?1, expires_at = ?2 WHERE plan_id = 'plan-expired-begin'",
            &vals![now - 10, now - 1],
        )
        .await
        .unwrap();
    let begin_err = db
        .begin_topology_plan_apply("plan-expired-begin", "key-exp-1")
        .await
        .expect_err("begin_topology_plan_apply must reject expired plans in SQL");
    assert!(format!("{begin_err:#}").contains("expired"));

    // 2. A reserved plan cannot be completed at or after its `expires_at` deadline.
    let deadline = now + 60;
    db.create_topology_plan(&NewTopologyPlan {
        plan_id: "plan-expired-complete".to_string(),
        plan_kind: "update_registry".to_string(),
        actor_kind: "system".to_string(),
        actor_id: None,
        actor_label: "tester".to_string(),
        actor_incarnation: None,
        scope: "instance".to_string(),
        input_versions_json: "{}".to_string(),
        effects_json: "[]".to_string(),
        warnings_json: "[]".to_string(),
        confirmation_hash: None,
        request_idempotency_key: None,
        expires_at: deadline,
    })
    .await
    .unwrap();
    db.begin_topology_plan_apply("plan-expired-complete", "key-exp-2")
        .await
        .unwrap();
    let complete_err = db
        .complete_topology_plan_apply(
            "plan-expired-complete",
            "key-exp-2",
            "{\"ok\":true}",
            deadline,
        )
        .await
        .expect_err("complete_topology_plan_apply must reject plans at or after expiry in SQL");
    assert!(format!("{complete_err:#}").contains("expired"));
    assert!(
        db.topology_plan("plan-expired-complete")
            .await
            .unwrap()
            .unwrap()
            .applied_at
            .is_none()
    );
}

#[tokio::test]
async fn create_surface_placement_serializes_overlapping_prefixes_on_binding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("placement-overlap.sqlite");
    let db = Database::open(&path).await.unwrap();
    let org_id = db.create_org("overlap-org", "Overlap Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:overlap",
            &org.stable_id,
            "overlap",
            "r2",
            None,
            Some("overlap-bucket"),
            Some("root"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let reg_a = db
        .create_managed_registry(org_id, "", "reg-a", "private", &[], false)
        .await
        .unwrap();
    let reg_b = db
        .create_managed_registry(org_id, "", "reg-b", "private", &[], false)
        .await
        .unwrap();

    let spec_parent = NewSurfacePlacementSpec {
        surface: SurfaceTarget::Registry(reg_a),
        name: "parent".to_owned(),
        binding_id,
        prefix: "team".to_owned(),
        kind: "complete".to_owned(),
        desired_state: "active".to_owned(),
        hash_range: None,
        desired_read_enabled: true,
        read_order: 0,
        requires_conditional_writes: false,
    };
    let spec_child = NewSurfacePlacementSpec {
        surface: SurfaceTarget::Registry(reg_b),
        name: "child".to_owned(),
        binding_id,
        prefix: "team/sub".to_owned(),
        kind: "complete".to_owned(),
        desired_state: "active".to_owned(),
        hash_range: None,
        desired_read_enabled: true,
        read_order: 0,
        requires_conditional_writes: false,
    };

    let (first, second) = tokio::join!(
        db.create_surface_placement(&spec_parent),
        db.create_surface_placement(&spec_child),
    );
    let (winner, loser) = match (first, second) {
        (Ok(w), Err(e)) | (Err(e), Ok(w)) => (w, e),
        (Ok(_), Ok(_)) => panic!("overlapping prefixes must not both commit"),
        (Err(e1), Err(e2)) => panic!("at least one placement must succeed: {e1:#}; {e2:#}"),
    };
    assert!(winner.id > 0);
    let failure = loser
        .downcast_ref::<SurfacePlacementCreateFailure>()
        .expect("typed placement failure");
    assert_eq!(failure.kind, SurfacePlacementCreateFailureKind::Conflict);

    // Non-overlapping sibling prefix on the same binding succeeds.
    let sibling = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(reg_b),
            name: "sibling".to_owned(),
            binding_id,
            prefix: "other-team".to_owned(),
            kind: "complete".to_owned(),
            desired_state: "active".to_owned(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    assert_eq!(sibling.prefix, "other-team");

    // Non-existent binding returns InvalidArgument cleanly.
    let missing_err = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(reg_b),
            name: "missing-binding".to_owned(),
            binding_id: 999_999,
            prefix: "missing".to_owned(),
            kind: "complete".to_owned(),
            desired_state: "active".to_owned(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .expect_err("missing binding must fail");
    let missing_failure = missing_err
        .downcast_ref::<SurfacePlacementCreateFailure>()
        .expect("typed placement failure");
    assert_eq!(
        missing_failure.kind,
        SurfacePlacementCreateFailureKind::InvalidArgument
    );
}

#[tokio::test]
async fn failed_write_authority_recovers_via_cancel_with_ineligible_observed_or_retry() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("authority-failed-recovery", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/auth-failed-recovery"), None)
        .await
        .unwrap();
    let mut spec = topology_placement(
        SurfaceTarget::Registry(registry_id),
        "primary",
        "auth-failed-recovery",
        1,
    );
    spec.binding_id = binding.id;
    let placement = db.create_surface_placement(&spec).await.unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let gen1 = create_valid_write_credential(&db, binding.id, "secret://auth-rec/write/v1").await;
    let rev1 = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "auth-rec-rev-1".into(),
            capability_fingerprint: "auth-rec-cap".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev1.revision, "valid", None, None)
        .await
        .unwrap();
    let state = db.binding_write_state(binding.id).await.unwrap().unwrap();
    let state = db
        .set_current_binding_write_revision(binding.id, rev1.revision, state.resource_version)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev1.revision)
        .await
        .unwrap();
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "auth-rec-incarnation",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            rev1.revision,
        )
        .await
        .unwrap();

    let gen2 = create_valid_write_credential(&db, binding.id, "secret://auth-rec/write/v2").await;
    let rev2 = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen2,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "auth-rec-rev-2".into(),
            capability_fingerprint: "auth-rec-cap".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev2.revision, "valid", None, None)
        .await
        .unwrap();
    db.set_current_binding_write_revision(binding.id, rev2.revision, state.resource_version)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev2.revision)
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
            rev2.revision,
        )
        .await
        .unwrap();
    let failed = db
        .fail_surface_write_authority(
            pending.id,
            pending.resource_version,
            pending.desired_generation,
            "simulated controller fence failure",
        )
        .await
        .unwrap();
    assert_eq!(failed.reconciliation_state, "failed");

    // Mark the previously observed binding revision invalid so the observed
    // writer is no longer eligible.
    db.observe_binding_write_revision(
        binding.id,
        rev1.revision,
        "invalid",
        Some("revoked"),
        Some(1),
    )
    .await
    .unwrap();

    // PUB-A3: `cancel_surface_write_promotion` must still exit `failed` into
    // `pending` at the next generation even when the observed writer became
    // ineligible (confirmation still enforces eligibility).
    let cancelled = db
        .cancel_surface_write_promotion(failed.id, failed.resource_version)
        .await
        .unwrap();
    assert_eq!(cancelled.reconciliation_state, "pending");
    assert_eq!(cancelled.desired_generation, failed.desired_generation + 1);
    assert!(
        db.confirm_surface_write_authority(
            cancelled.id,
            cancelled.resource_version,
            cancelled.desired_generation,
        )
        .await
        .is_err(),
        "confirming an ineligible cancelled writer must still fail closed"
    );

    // Failing again and retrying with `retry_surface_write_authority` also
    // advances generation and re-enters `pending`.
    let failed_again = db
        .fail_surface_write_authority(
            cancelled.id,
            cancelled.resource_version,
            cancelled.desired_generation,
            "still ineligible",
        )
        .await
        .unwrap();
    let retried = db
        .retry_surface_write_authority(failed_again.id, failed_again.resource_version)
        .await
        .unwrap();
    assert_eq!(retried.reconciliation_state, "pending");
    assert_eq!(
        retried.desired_generation,
        failed_again.desired_generation + 1
    );
}

#[tokio::test]
async fn write_authority_promotion_fences_old_writer_cancelled_candidate_and_leases() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db
        .register_registry("auth-fence-old-writer", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/var/lib/aos-hub/auth-fence-old"), None)
        .await
        .unwrap();
    let gen1 = create_valid_write_credential(&db, binding.id, "secret://auth-fence/write/v1").await;
    let rev = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "auth-fence-v1".into(),
            capability_fingerprint: "writes+cond".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let first = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary-a".into(),
            binding_id: binding.id,
            prefix: "a".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let first = db
        .observe_surface_placement(first.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(first.id, rev.revision)
        .await
        .unwrap();
    let second = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary-b".into(),
            binding_id: binding.id,
            prefix: "b".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let second = db
        .observe_surface_placement(second.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(second.id, rev.revision)
        .await
        .unwrap();

    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "inc-auth-fence-1",
            first.id,
            first.resource_version,
            first.write_spec_version,
            rev.revision,
        )
        .await
        .unwrap();

    // PUB-A1: A live publish lease blocks promotion request and removal.
    let future_now = unix_now();
    assert_eq!(
        db.acquire_publish_lease(registry_id, "live-writer-token", future_now)
            .await
            .unwrap(),
        None
    );
    assert!(
        db.request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            first.id,
            second.id,
            second.write_spec_version,
            rev.revision,
        )
        .await
        .is_err(),
        "live publish lease must block write-authority promotion request"
    );
    assert!(
        !db.remove_surface_write_authority(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            authority.observed_generation.unwrap(),
        )
        .await
        .unwrap(),
        "live publish lease must block write-authority removal"
    );
    db.release_publish_lease(registry_id, "live-writer-token")
        .await
        .unwrap();

    // Request promotion from `first` -> `second`, then cancel (`PUB-A4`).
    let pending = db
        .request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            first.id,
            second.id,
            second.write_spec_version,
            rev.revision,
        )
        .await
        .unwrap();
    assert_eq!(pending.desired_placement_id, second.id);

    // PUB-A4: Cancelling a promotion to a distinct candidate placement must
    // increment the cancelled candidate's `resource_version` so stale writers
    // pinned to `second` are durably fenced before `first` is confirmed back.
    let second_before_cancel = db.surface_placement(second.id).await.unwrap().unwrap();
    let cancelled = db
        .cancel_surface_write_promotion(pending.id, pending.resource_version)
        .await
        .unwrap();
    let second_after_cancel = db.surface_placement(second.id).await.unwrap().unwrap();
    assert_eq!(
        second_after_cancel.resource_version,
        second_before_cancel.resource_version + 1
    );

    // PUB-A1: Explicit fence-floor API rejects confirmation below desired_generation.
    assert!(
        db.confirm_surface_write_authority_after_fence(
            cancelled.id,
            cancelled.resource_version,
            cancelled.desired_generation,
            cancelled.desired_generation - 1,
            None,
        )
        .await
        .is_err()
    );
    let restored = db
        .confirm_surface_write_authority_after_fence(
            cancelled.id,
            cancelled.resource_version,
            cancelled.desired_generation,
            cancelled.desired_generation,
            None,
        )
        .await
        .unwrap();
    assert_eq!(restored.reconciliation_state, "ready");
    assert_eq!(restored.observed_placement_id, Some(first.id));

    // Promote `first` -> `second` and confirm; verify old writer `first`'s
    // `resource_version` is bumped atomically (`PUB-A1`) and expired leases are purged.
    let pending_move = db
        .request_surface_write_promotion(
            restored.id,
            &restored.incarnation_id,
            restored.resource_version,
            first.id,
            second.id,
            second.write_spec_version,
            rev.revision,
        )
        .await
        .unwrap();
    // Insert an already-expired lease row to verify confirmation cleans it up.
    db.backend
        .execute(
            "INSERT INTO publish_leases (registry_id, holder_token_id, deadline)
             VALUES (?1, 'expired-old-writer', 1)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let first_before_confirm = db.surface_placement(first.id).await.unwrap().unwrap();
    let moved = db
        .confirm_surface_write_authority_after_fence(
            pending_move.id,
            pending_move.resource_version,
            pending_move.desired_generation,
            pending_move.desired_generation,
            None,
        )
        .await
        .unwrap();
    assert_eq!(moved.observed_placement_id, Some(second.id));
    let first_after_confirm = db.surface_placement(first.id).await.unwrap().unwrap();
    assert_eq!(
        first_after_confirm.resource_version,
        first_before_confirm.resource_version + 1,
        "confirming a cross-placement move must bump the old placement's resource_version"
    );
    let leftover_lease = db
        .backend
        .query_opt(
            "SELECT 1 FROM publish_leases WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        leftover_lease.is_none(),
        "expired publish leases must be purged on write-authority confirmation"
    );
}

#[tokio::test]
async fn cache_write_authority_and_tickets_serialize_on_cache_gc_state() {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db
        .create_org("cache-auth-org", "Cache Auth Org")
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "cache-auth-org/cache-auth",
            "Cache Auth",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/var/lib/aos-hub/cache-auth"), None)
        .await
        .unwrap();
    db.grant_consumer_scope(
        GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:cache-auth-binding",
    )
    .await
    .unwrap();
    let gen1 = create_valid_write_credential(&db, binding.id, "secret://cache-auth/write/v1").await;
    let gen2 = create_valid_write_credential(&db, binding.id, "secret://cache-auth/write/v2").await;
    let rev1 = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "cache-auth-v1".into(),
            capability_fingerprint: "writes+cond".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev1.revision, "valid", None, None)
        .await
        .unwrap();
    let rev2 = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen2,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "cache-auth-v2".into(),
            capability_fingerprint: "writes+cond".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev2.revision, "valid", None, None)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "cache-primary".into(),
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
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev1.revision)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, rev2.revision)
        .await
        .unwrap();
    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::BinaryCache(cache_id),
            "inc-cache-auth-1",
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            rev1.revision,
        )
        .await
        .unwrap();

    // PUB-A2: An active cache write ticket blocks promotion request and removal.
    let ticket = db
        .begin_cache_write_ticket(
            "tkt-cache-auth-1",
            cache_id,
            placement.id,
            placement.resource_version,
            rev1.revision,
            gen1,
            "nar/test.nar.zst",
            16,
            "single",
            Some(org_id),
            0,
            0,
            500,
            100,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    assert!(
        db.request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            placement.id,
            placement.id,
            placement.write_spec_version,
            rev2.revision,
        )
        .await
        .is_err(),
        "active cache write ticket must block cache write-authority promotion"
    );
    assert!(
        !db.remove_surface_write_authority(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            authority.observed_generation.unwrap(),
        )
        .await
        .unwrap(),
        "active cache write ticket must block cache write-authority removal"
    );

    // Abort the ticket so promotion can start.
    db.abort_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, "aborted", 101)
        .await
        .unwrap();
    let state_before = db.cache_gc_topology_state(cache_id).await.unwrap().unwrap();
    let pending = db
        .request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            placement.id,
            placement.id,
            placement.write_spec_version,
            rev2.revision,
        )
        .await
        .unwrap();
    assert_eq!(pending.reconciliation_state, "pending");

    // PUB-A2: While cache write authority is pending, ALL ticket admission paths
    // (single, proxy batch, and replication) must fail closed.
    assert!(
        db.begin_cache_write_ticket(
            "tkt-blocked-single",
            cache_id,
            placement.id,
            placement.resource_version,
            rev1.revision,
            gen1,
            "nar/blocked.nar.zst",
            16,
            "single",
            Some(org_id),
            0,
            0,
            500,
            102,
            None,
            None,
            None,
            &[],
        )
        .await
        .is_err()
    );
    assert!(
        db.begin_cache_proxy_write_tickets(
            cache_id,
            placement.id,
            placement.resource_version,
            rev1.revision,
            gen1,
            Some(org_id),
            500,
            102,
            &[crate::db::UploadTicketRequest {
                ticket_id: "tkt-blocked-proxy".into(),
                object_key: "nar/blocked-proxy.nar.zst".into(),
                declared_size: 16,
            }],
        )
        .await
        .is_err()
    );
    assert!(
        db.begin_cache_replication_write_ticket(
            "repl:blocked-repl",
            cache_id,
            placement.id,
            placement.resource_version,
            "nar/blocked-repl.nar.zst",
            16,
            Some(org_id),
            16,
            1,
            500,
            102,
            None,
            None,
            &[],
            None,
        )
        .await
        .is_err()
    );

    // Confirming promotion advances `cache_gc_state.epoch` and `topology_generation`.
    let confirmed = db
        .confirm_surface_write_authority(
            pending.id,
            pending.resource_version,
            pending.desired_generation,
        )
        .await
        .unwrap();
    assert_eq!(confirmed.reconciliation_state, "ready");
    let state_after = db.cache_gc_topology_state(cache_id).await.unwrap().unwrap();
    assert!(
        state_after.epoch > state_before.epoch,
        "confirming cache write authority must advance cache_gc_state.epoch"
    );
    assert!(
        state_after.topology_generation > state_before.topology_generation,
        "confirming cache write authority must advance cache_gc_state.topology_generation"
    );
}

#[tokio::test]
async fn write_authority_persists_fenced_generation_floor_and_rejects_superseded_writers() {
    let db = Database::open_in_memory().await.unwrap();
    let registry_id = db.register_registry("floor-reg", &[], false).await.unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/floor-reg"), None)
        .await
        .unwrap();
    let gen1 = create_valid_write_credential(&db, binding.id, "secret://floor/write/v1").await;
    let rev = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding.id,
            write_credential_generation: gen1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "floor-v1".into(),
            capability_fingerprint: "writes+cond".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding.id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let first = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "first".into(),
            binding_id: binding.id,
            prefix: "first".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let first = db
        .observe_surface_placement(first.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(first.id, rev.revision)
        .await
        .unwrap();
    let second = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "second".into(),
            binding_id: binding.id,
            prefix: "second".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let second = db
        .observe_surface_placement(second.id, "ready", "complete", 1)
        .await
        .unwrap();
    db.bind_surface_placement_write_capability(second.id, rev.revision)
        .await
        .unwrap();

    let authority = db
        .create_surface_write_authority(
            SurfaceTarget::Registry(registry_id),
            "inc-floor-1",
            first.id,
            first.resource_version,
            first.write_spec_version,
            rev.revision,
        )
        .await
        .unwrap();
    assert_eq!(authority.desired_generation, 1);

    // Generation 1 writer passes floor verification while authority is ready at 1.
    db.verify_surface_write_authority_generation_floor(SurfaceTarget::Registry(registry_id), 1)
        .await
        .unwrap();

    // Promote from `first` -> `second` (desired_generation = 2).
    let pending = db
        .request_surface_write_promotion(
            authority.id,
            &authority.incarnation_id,
            authority.resource_version,
            first.id,
            second.id,
            second.write_spec_version,
            rev.revision,
        )
        .await
        .unwrap();
    assert_eq!(pending.desired_generation, 2);

    // While pending, generation-floor verification refuses writes.
    assert!(
        db.verify_surface_write_authority_generation_floor(SurfaceTarget::Registry(registry_id), 1)
            .await
            .is_err()
    );
    assert!(
        db.verify_surface_write_authority_generation_floor(SurfaceTarget::Registry(registry_id), 2)
            .await
            .is_err()
    );

    // Fencing below desired_generation is refused; fencing at 2 persists floor = 2.
    assert!(
        db.record_surface_write_authority_fence(pending.id, 1, None)
            .await
            .is_err()
    );
    let fenced = db
        .record_surface_write_authority_fence(pending.id, pending.desired_generation, None)
        .await
        .unwrap();
    assert_eq!(fenced, 2);
    assert_eq!(
        db.surface_write_authority_fenced_generation(pending.id)
            .await
            .unwrap(),
        Some(2)
    );
    // Floor cannot regress below 2.
    assert!(
        db.record_surface_write_authority_fence(pending.id, 1, None)
            .await
            .is_err()
    );

    // Confirm after fence succeeds and keeps persisted floor at 2.
    let confirmed = db
        .confirm_surface_write_authority_after_fence(
            pending.id,
            pending.resource_version,
            pending.desired_generation,
            fenced,
            None,
        )
        .await
        .unwrap();
    assert_eq!(confirmed.reconciliation_state, "ready");
    assert_eq!(confirmed.observed_generation, Some(2));
    assert_eq!(
        db.surface_write_authority_fenced_generation(confirmed.id)
            .await
            .unwrap(),
        Some(2)
    );

    // Superseded generation 1 writer is rejected, while generation 2 writer passes.
    assert!(
        db.verify_surface_write_authority_generation_floor(SurfaceTarget::Registry(registry_id), 1)
            .await
            .is_err()
    );
    db.verify_surface_write_authority_generation_floor(SurfaceTarget::Registry(registry_id), 2)
        .await
        .unwrap();
}
