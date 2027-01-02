//! Exercises OCI commit ordering against replacement of indexed release roots.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

use super::{BeginOciPublication, OciPublicationRequiredPlacement, tests};
use crate::backend::SqlxBackend;
use crate::db::Database;

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
async fn release_commit_waits_for_reindexed_root() -> Result<()> {
    let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")
        .context("AOS_TEST_POSTGRES_SOCKET is required")?;
    anyhow::ensure!(socket.starts_with('/'), "a local Unix socket is required");

    let schema = format!("release_root_{}", uuid::Uuid::new_v4().simple());
    let options = PgConnectOptions::new()
        .host(&socket)
        .username("postgres")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable);
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await?;
    sqlx::raw_sql(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await?;
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await?;

    let result = check_replacement(&pool, &admin).await;
    pool.close().await;
    let cleanup = sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await;
    admin.close().await;
    result?;
    cleanup?;
    Ok(())
}

async fn check_replacement(pool: &sqlx::PgPool, admin: &sqlx::PgPool) -> Result<()> {
    let db = Database::with_backend(Box::new(SqlxBackend::Postgres(pool.clone()))).await?;
    let (db, registry_id, placement_id) = tests::catalog_database_with_backend(db).await;
    let catalog = tests::catalog_fixture(registry_id, placement_id);
    tests::record_catalog_bytes(&db, &catalog).await;
    let repository = db.index_oci_repository_catalog(&catalog).await?;
    let graph = db
        .oci_repository_closed_graph(repository.id, &[catalog.objects[0].descriptor.clone()])
        .await?;
    let release_tag = "1.0.0";
    let sidecar = aos_oci_types::Sha256Digest::digest(b"signed container release").encoded();
    sqlx::query(
        "INSERT INTO releases
           (id, registry_id, semver, tag_oid, commit_oid, signer, tagged_at, pack_present)
         VALUES (91001, $1, $2, 'verified-tag', 'verified-commit', 'test signer', $3, 1)",
    )
    .bind(registry_id)
    .bind(release_tag)
    .bind(catalog.observed_at)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO oci_release_roots
           (registry_id, release_id, release_tag, repository_id, container_name,
            index_digest, source_commit, verified_tag_oid, catalog_digest, created_at)
         VALUES ($1, 91001, $2, $3, $4, $5, 'verified-commit', 'verified-tag', $6, $7)",
    )
    .bind(registry_id)
    .bind(release_tag)
    .bind(repository.id)
    .bind(catalog.repository.as_str())
    .bind(catalog.root_digest.to_string())
    .bind(&sidecar)
    .bind(catalog.observed_at)
    .execute(pool)
    .await?;

    let placement = db.surface_placement(placement_id).await?.unwrap();
    let revision = db
        .placement_publication_write_revision(placement_id)
        .await?
        .unwrap();
    let now = catalog.observed_at + 100;
    let publication = db
        .begin_oci_publication(&BeginOciPublication {
            registry_id,
            repository_id: repository.id,
            writer_id: "writer:release".into(),
            token_id: "token:release".into(),
            target_tag: Some(aos_oci_types::Tag::parse(release_tag)?),
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest: catalog.root_digest,
            catalog_digest: super::oci_catalog_declaration_digest(catalog.root_digest, &graph)?,
            release_tag: Some(release_tag.into()),
            sidecar_sha256_hex: Some(sidecar),
            required_placements: vec![OciPublicationRequiredPlacement {
                placement_id,
                placement_resource_version: placement.resource_version,
                placement_write_spec_version: placement.write_spec_version,
                placement_observation_version: placement.observation_version.unwrap(),
                binding_id: revision.binding_id,
                binding_write_revision: revision.revision,
                revision_fingerprint: revision.revision_fingerprint,
                capability_fingerprint: revision.capability_fingerprint,
            }],
            source_kind: "release".into(),
            idempotency_key: "release-publication".into(),
            now,
            expires_at: now + 60,
        })
        .await?;
    let publication = tests::freeze_publication_graph(
        &db,
        publication,
        repository.id,
        placement_id,
        &graph,
        now + 1,
    )
    .await;
    let frozen = db
        .oci_publication_catalog(
            &publication.id,
            &publication.writer_id,
            &publication.token_id,
            "release:test",
            now + 2,
        )
        .await?;

    // Reindexing already locks the registry before replacing its derived roots.
    // Hold that transaction open until the ordinary commit reaches its row lock.
    let mut reindex = pool.begin().await?;
    let guard = Database::registry_index_mutation_guard(registry_id, Some(placement_id));
    let guard_sql = guard.statement.sql.replace("?1", "$1").replace("?2", "$2");
    assert_eq!(
        sqlx::query(&guard_sql)
            .bind(registry_id)
            .bind(placement_id)
            .execute(&mut *reindex)
            .await?
            .rows_affected(),
        1,
    );
    let reindex_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *reindex)
        .await?;
    sqlx::raw_sql(
        "CREATE TEMP TABLE saved_root AS SELECT * FROM oci_release_roots;
         DELETE FROM oci_release_roots;
         INSERT INTO oci_release_roots SELECT * FROM saved_root;",
    )
    .execute(&mut *reindex)
    .await?;

    let db = Arc::new(db);
    let committing_db = db.clone();
    let committing = tokio::spawn(async move {
        committing_db
            .commit_oci_publication(
                &publication.id,
                &publication.writer_id,
                &publication.token_id,
                publication.resource_version,
                "commit:release",
                publication.confirmation_hash,
                &frozen,
                now + 2,
            )
            .await
    });
    let waiting = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                 WHERE $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(reindex_pid)
            .fetch_one(admin)
            .await?;
            if blocked {
                return Ok::<(), sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    // Release the blocker even if the observation times out, so cleanup is bounded.
    reindex.commit().await?;
    let committed = tokio::time::timeout(Duration::from_secs(10), committing).await;
    waiting??;
    let committed = committed???;
    assert_eq!(committed.state, "ready");
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
async fn digest_only_and_manual_oci_publications_succeed_on_postgres() -> Result<()> {
    let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")
        .context("AOS_TEST_POSTGRES_SOCKET is required")?;
    anyhow::ensure!(socket.starts_with('/'), "a local Unix socket is required");

    let schema = format!("oci_digest_pub_{}", uuid::Uuid::new_v4().simple());
    let options = PgConnectOptions::new()
        .host(&socket)
        .username("postgres")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable);
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await?;
    sqlx::raw_sql(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await?;
    let pool = PgPoolOptions::new()
        .max_connections(6)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await?;

    let result = check_digest_only_and_manual_publications(&pool).await;
    pool.close().await;
    let cleanup = sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await;
    admin.close().await;
    result?;
    cleanup?;
    Ok(())
}

async fn check_digest_only_and_manual_publications(pool: &sqlx::PgPool) -> Result<()> {
    let db = Database::with_backend(Box::new(SqlxBackend::Postgres(pool.clone()))).await?;
    let (db, registry_id, placement_id) = tests::catalog_database_with_backend(db).await;
    let catalog = tests::catalog_fixture(registry_id, placement_id);
    tests::record_catalog_bytes(&db, &catalog).await;
    let repository = db.index_oci_repository_catalog(&catalog).await?;
    let graph = db
        .oci_repository_closed_graph(repository.id, &[catalog.objects[0].descriptor.clone()])
        .await?;
    let catalog_digest = super::oci_catalog_declaration_digest(catalog.root_digest, &graph)?;
    let release_tag = "1.0.0";
    let sidecar = aos_oci_types::Sha256Digest::digest(b"signed digest-only release").encoded();
    sqlx::query(
        "INSERT INTO releases
           (id, registry_id, semver, tag_oid, commit_oid, signer, tagged_at, pack_present)
         VALUES (91002, $1, $2, 'verified-tag', 'verified-commit', 'test signer', $3, 1)",
    )
    .bind(registry_id)
    .bind(release_tag)
    .bind(catalog.observed_at)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO oci_release_roots
           (registry_id, release_id, release_tag, repository_id, container_name,
            index_digest, source_commit, verified_tag_oid, catalog_digest, created_at)
         VALUES ($1, 91002, $2, $3, $4, $5, 'verified-commit', 'verified-tag', $6, $7)",
    )
    .bind(registry_id)
    .bind(release_tag)
    .bind(repository.id)
    .bind(catalog.repository.as_str())
    .bind(catalog.root_digest.to_string())
    .bind(&sidecar)
    .bind(catalog.observed_at)
    .execute(pool)
    .await?;

    let placement = db.surface_placement(placement_id).await?.unwrap();
    let revision = db
        .placement_publication_write_revision(placement_id)
        .await?
        .unwrap();
    let required_placements = vec![OciPublicationRequiredPlacement {
        placement_id,
        placement_resource_version: placement.resource_version,
        placement_write_spec_version: placement.write_spec_version,
        placement_observation_version: placement.observation_version.unwrap(),
        binding_id: revision.binding_id,
        binding_write_revision: revision.revision,
        revision_fingerprint: revision.revision_fingerprint,
        capability_fingerprint: revision.capability_fingerprint,
    }];
    let now = catalog.observed_at + 100;

    // 1. Digest-only verified release publication (`target_tag: None`).
    let release_pub = db
        .begin_oci_publication(&BeginOciPublication {
            registry_id,
            repository_id: repository.id,
            writer_id: "writer:pg-digest-release".into(),
            token_id: "token:pg-digest-release".into(),
            target_tag: None,
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest: catalog.root_digest,
            catalog_digest,
            release_tag: Some(release_tag.into()),
            sidecar_sha256_hex: Some(sidecar),
            required_placements: required_placements.clone(),
            source_kind: "release".into(),
            idempotency_key: "pg-digest-release".into(),
            now,
            expires_at: now + 60,
        })
        .await?;
    let release_pub = tests::freeze_publication_graph(
        &db,
        release_pub,
        repository.id,
        placement_id,
        &graph,
        now + 1,
    )
    .await;
    let release_frozen = db
        .oci_publication_catalog(
            &release_pub.id,
            &release_pub.writer_id,
            &release_pub.token_id,
            "release:pg-digest",
            now + 2,
        )
        .await?;
    let release_ready = db
        .commit_oci_publication(
            &release_pub.id,
            &release_pub.writer_id,
            &release_pub.token_id,
            release_pub.resource_version,
            "commit:pg-digest-release",
            release_pub.confirmation_hash,
            &release_frozen,
            now + 2,
        )
        .await?;
    assert_eq!(release_ready.state, "ready");
    assert_eq!(release_ready.target_tag, None);

    // 2. Digest-only manual publication (`target_tag: None`, `release_tag: None`).
    let manual_digest_pub = db
        .begin_oci_publication(&BeginOciPublication {
            registry_id,
            repository_id: repository.id,
            writer_id: "writer:pg-digest-manual".into(),
            token_id: "token:pg-digest-manual".into(),
            target_tag: None,
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest: catalog.root_digest,
            catalog_digest,
            release_tag: None,
            sidecar_sha256_hex: None,
            required_placements: required_placements.clone(),
            source_kind: "manual".into(),
            idempotency_key: "pg-digest-manual".into(),
            now: now + 3,
            expires_at: now + 63,
        })
        .await?;
    let manual_digest_pub = tests::freeze_publication_graph(
        &db,
        manual_digest_pub,
        repository.id,
        placement_id,
        &graph,
        now + 4,
    )
    .await;
    let manual_digest_frozen = db
        .oci_publication_catalog(
            &manual_digest_pub.id,
            &manual_digest_pub.writer_id,
            &manual_digest_pub.token_id,
            "manual:pg-digest",
            now + 5,
        )
        .await?;
    let manual_digest_ready = db
        .commit_oci_publication(
            &manual_digest_pub.id,
            &manual_digest_pub.writer_id,
            &manual_digest_pub.token_id,
            manual_digest_pub.resource_version,
            "commit:pg-digest-manual",
            manual_digest_pub.confirmation_hash,
            &manual_digest_frozen,
            now + 5,
        )
        .await?;
    assert_eq!(manual_digest_ready.state, "ready");
    assert_eq!(manual_digest_ready.target_tag, None);

    // 3. Tagged manual publication (`target_tag: Some(...)`, `release_tag: None`).
    let manual_tag = aos_oci_types::Tag::parse("manual-pg-v1")?;
    let manual_tag_pub = db
        .begin_oci_publication(&BeginOciPublication {
            registry_id,
            repository_id: repository.id,
            writer_id: "writer:pg-tag-manual".into(),
            token_id: "token:pg-tag-manual".into(),
            target_tag: Some(manual_tag.clone()),
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest: catalog.root_digest,
            catalog_digest,
            release_tag: None,
            sidecar_sha256_hex: None,
            required_placements,
            source_kind: "manual".into(),
            idempotency_key: "pg-tag-manual".into(),
            now: now + 6,
            expires_at: now + 66,
        })
        .await?;
    let manual_tag_pub = tests::freeze_publication_graph(
        &db,
        manual_tag_pub,
        repository.id,
        placement_id,
        &graph,
        now + 7,
    )
    .await;
    let manual_tag_frozen = db
        .oci_publication_catalog(
            &manual_tag_pub.id,
            &manual_tag_pub.writer_id,
            &manual_tag_pub.token_id,
            "manual:pg-tag",
            now + 8,
        )
        .await?;
    let manual_tag_ready = db
        .commit_oci_publication(
            &manual_tag_pub.id,
            &manual_tag_pub.writer_id,
            &manual_tag_pub.token_id,
            manual_tag_pub.resource_version,
            "commit:pg-tag-manual",
            manual_tag_pub.confirmation_hash,
            &manual_tag_frozen,
            now + 8,
        )
        .await?;
    assert_eq!(manual_tag_ready.state, "ready");
    assert_eq!(manual_tag_ready.target_tag, Some(manual_tag));
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
async fn nullable_keytext_casts_accept_none_for_cache_presence_and_oci_gc_success() -> Result<()> {
    let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")
        .context("AOS_TEST_POSTGRES_SOCKET is required")?;
    anyhow::ensure!(socket.starts_with('/'), "a local Unix socket is required");

    let schema = format!("null_casts_{}", uuid::Uuid::new_v4().simple());
    let options = PgConnectOptions::new()
        .host(&socket)
        .username("postgres")
        .database("postgres")
        .ssl_mode(PgSslMode::Disable);
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await?;
    sqlx::raw_sql(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await?;
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await?;

    let result = check_nullable_keytext_casts(&pool).await;
    pool.close().await;
    let cleanup = sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await;
    admin.close().await;
    result?;
    cleanup?;
    Ok(())
}

async fn check_nullable_keytext_casts(pool: &sqlx::PgPool) -> Result<()> {
    use crate::db::{
        CacheObjectPresenceObservation, NewSurfacePlacementSpec, OciGcDeleteOutcome,
        RecordOciGcDeletionSuccess, SurfaceTarget,
    };

    let db = Database::with_backend(Box::new(SqlxBackend::Postgres(pool.clone()))).await?;

    // 1. Exercise stage_cache_object_presence & stage_cache_object_presence_idempotent
    //    with None for observed_hash, observed_size, etag, and provider_version on PostgreSQL.
    let org_id = db.create_org("pg-nulls", "PG Nulls").await?;
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "pg-nulls/pg-cache",
            "PG Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await?;
    let cache = db
        .binary_cache_by_slug("pg-nulls/pg-cache")
        .await?
        .context("created binary cache disappeared")?;
    assert_eq!(cache.id, cache_id);
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/pg-nulls"), None)
        .await?;
    db.grant_consumer_scope(
        crate::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &cache.owner_scope_key,
        "instance_default",
        "system:test",
        "pg-nulls-cache-grant",
    )
    .await?;
    let cache_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache.id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "cache".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await?;
    db.observe_surface_placement(cache_placement.id, "ready", "complete", 1)
        .await?;
    db.backend
        .execute(
            "INSERT INTO cache_gc_state
               (cache_id, epoch, epoch_owner_token, inventory_generation, resource_version)
             VALUES (?1, 0, 'init', 1, 1)
             ON CONFLICT(cache_id) DO NOTHING",
            &vals![cache.id],
        )
        .await?;
    db.begin_cache_inventory_topology(cache.id, 2, 0, "pg-null-owner", 1_000, 1_600)
        .await?;
    db.stage_cache_surface_object_identity(
        cache.id,
        2,
        cache_placement.id,
        "pg-null-owner",
        "nar/pg-null-one.nar.zst",
        &"1".repeat(64),
        10,
    )
    .await?;
    db.stage_cache_surface_object_identity(
        cache.id,
        2,
        cache_placement.id,
        "pg-null-owner",
        "nar/pg-null-two.nar.zst",
        &"2".repeat(64),
        20,
    )
    .await?;
    db.stage_cache_object_presence(
        "pg-null-owner",
        &CacheObjectPresenceObservation {
            cache_id: cache.id,
            inventory_generation: 2,
            object_key: "nar/pg-null-one.nar.zst".into(),
            placement_id: cache_placement.id,
            state: "missing".into(),
            observed_hash: None,
            observed_size: None,
            etag: None,
            provider_version: None,
            observed_at: 1_001,
        },
    )
    .await?;
    let idempotent_obs = CacheObjectPresenceObservation {
        cache_id: cache.id,
        inventory_generation: 2,
        object_key: "nar/pg-null-two.nar.zst".into(),
        placement_id: cache_placement.id,
        state: "missing".into(),
        observed_hash: None,
        observed_size: None,
        etag: None,
        provider_version: None,
        observed_at: 1_002,
    };
    db.stage_cache_object_presence_idempotent("pg-null-owner", &idempotent_obs)
        .await?;
    db.stage_cache_object_presence_idempotent("pg-null-owner", &idempotent_obs)
        .await?;

    // 2. Exercise record_oci_gc_placement_action_success with AlreadyAbsent and
    //    conditional_etag = None, provider_request_id = None on PostgreSQL.
    let (db, registry_id, placement_id) = tests::catalog_database_with_backend(db).await;
    let placement = db.surface_placement(placement_id).await?.unwrap();
    let reg_binding = db.binding(placement.binding_id).await?.unwrap();
    let revision = db
        .placement_publication_write_revision(placement_id)
        .await?
        .unwrap();
    let digest = aos_oci_types::Sha256Digest::digest(b"pg-gc-already-absent");
    let object_key = super::oci_blob_object_key(digest);
    let run_digest = aos_oci_types::Sha256Digest::digest(b"pg-gc-run").to_string();

    db.backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES (?1, 1, 0, 0, 100)
             ON CONFLICT(registry_id) DO UPDATE SET mutation_epoch = 1",
            &vals![registry_id],
        )
        .await?;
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
             VALUES ('pg-null-gc-run', ?1, 'op', 'pg-null-plan', 'pg-null-apply',
                     'applying', 1, 1, 0, ?2, ?2, ?2, ?2, ?2, ?2, 1, 20, 0, 20,
                     1, 0, 0, 1, 10000, 10, 20, NULL, NULL, 1)",
            &vals![registry_id, run_digest],
        )
        .await?;
    db.backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'pg-null-gc-run', 20)",
            &vals![registry_id],
        )
        .await?;
    db.backend
        .execute(
            "INSERT INTO oci_provider_inventory_generations
               (id, registry_id, placement_id, collector_id,
                collector_claim_token, collector_lease_expires_at,
                idempotency_key, source_kind, captured_mutation_epoch,
                placement_resource_version, placement_write_spec_version,
                placement_observation_version, binding_id,
                binding_resource_version, binding_write_revision, state,
                active_slot, inventory_digest, object_count, byte_count,
                untracked_object_count, checkpoint_ordinal, started_at,
                observed_at, completed_at, resource_version)
             VALUES ('pg-null-inv', ?1, ?2, 'collector', 'tok', NULL, 'inv-k',
                     'provider_enumeration_v1', 1, ?3, ?4, ?5, ?6, ?7, ?8,
                     'complete', NULL, ?9, 0, 0, 0, 0, 10, 15, 15, 1)",
            &vals![
                registry_id,
                placement.id,
                placement.resource_version,
                placement.write_spec_version,
                placement.observation_version.unwrap(),
                reg_binding.id,
                reg_binding.resource_version,
                revision.revision,
                run_digest
            ],
        )
        .await?;
    let delete_cred = db
        .set_binding_credential_revision(
            reg_binding.id,
            "delete",
            "secret://pg-null-gc/delete/v1",
            0,
            &"0".repeat(64),
            "test",
        )
        .await?;
    let delete_cred = db
        .validate_binding_credential_revision(
            reg_binding.id,
            "delete",
            delete_cred.generation,
            "valid",
            None,
            delete_cred.head_resource_version,
        )
        .await?;
    let reg_binding = db.binding(placement.binding_id).await?.unwrap();
    db.backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name, placement_prefix,
                placement_resource_version, placement_write_spec_version,
                placement_observation_version, binding_id, binding_resource_version,
                binding_write_revision, delete_credential_purpose,
                delete_credential_generation, delete_capability_fingerprint,
                delete_capability_resource_version, delete_capability_observed_at,
                inventory_generation_id, inventory_digest, inventory_observed_at)
             VALUES ('pg-null-gc-run', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                     'delete', ?11, 'r2-if-match', 1, 15, 'pg-null-inv', ?12, 15)",
            &vals![
                registry_id,
                placement.id,
                placement.name,
                placement.prefix,
                placement.resource_version,
                placement.write_spec_version,
                placement.observation_version.unwrap(),
                reg_binding.id,
                reg_binding.resource_version,
                revision.revision,
                delete_cred.generation,
                run_digest
            ],
        )
        .await?;
    db.backend
        .execute(
            "INSERT INTO oci_gc_credential_holds (run_id, binding_id, purpose, generation)
             VALUES ('pg-null-gc-run', ?1, 'delete', ?2)",
            &vals![reg_binding.id, delete_cred.generation],
        )
        .await?;
    db.backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, resource_version)
             VALUES ('pg-null-gc-run', ?1, ?2, 'application/octet-stream', 20, ?3,
                     1, 1, 0, 1, 'deleting', 1)",
            &vals![registry_id, digest.to_string(), object_key],
        )
        .await?;
    db.backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, resource_version)
             VALUES ('pg-null-action', 'pg-null-gc-run', ?1, ?2, ?3, ?4, ?2, 20,
                     NULL, 'pg-null-inv', 0, 'pending', 0, 8, 50, 1)",
            &vals![registry_id, digest.to_string(), placement.id, object_key],
        )
        .await?;

    let claim = db
        .claim_oci_gc_placement_action("pg-worker", "pg-claim", 100, 300)
        .await?
        .context("expected claimable PG OCI GC action")?;
    let success = RecordOciGcDeletionSuccess {
        action_id: claim.action_id,
        claim_token: claim.claim_token,
        response_idempotency_key: "pg-null-already-absent".into(),
        outcome: OciGcDeleteOutcome::AlreadyAbsent,
        conditional_etag: None,
        provider_request_id: None,
        confirmed_at: 105,
    };
    let confirmed = db.record_oci_gc_placement_action_success(&success).await?;
    assert_eq!(confirmed.state, "confirmed_absent");
    let replayed = db.record_oci_gc_placement_action_success(&success).await?;
    assert_eq!(replayed, confirmed);
    Ok(())
}
