//! Disposable test and `do-e2e` topology fixtures for cache GC and write-ticket settlement.

use anyhow::{bail, Context, Result};

use crate::backend::Statement;
use crate::db::Database;

use super::types::CacheWriteTicketRecord;
use super::write_tickets::row_to_cache_write_ticket;

#[derive(Debug, PartialEq, Eq)]
pub struct TestWriteTicketSettlement {
    pub state: String,
    pub quota_state: String,
    pub active_slot: Option<i64>,
    pub covered_inventory_generation: Option<i64>,
    pub recovery_attempts: i64,
    pub finished_at: Option<i64>,
}

impl Database {
    /// Installs the disposable live-workerd topology fixture.
    ///
    /// This method exists only in tests and the non-default
    /// `do-e2e-test-support` feature used by the workerd integration artifact.
    ///
    /// # Errors
    ///
    /// Returns an error when fixture insertion fails.
    pub async fn install_do_e2e_topology_fixture(&self) -> Result<()> {
        if let Some(cache) = self.binary_cache_by_slug("flat-cache").await? {
            if self.cache_gc_topology_state(cache.id).await?.is_some() {
                return Ok(());
            }
            bail!("disposable flat-cache fixture has incomplete GC topology");
        }

        self.install_write_failure_test_tickets().await?;
        self.backend
            .checked_batch(&[
                Statement::new(
                    "INSERT INTO authorization_scopes
                     (scope_key, kind, org_id, parent_scope_key,
                      resource_stable_id, created_at)
                     VALUES
                       ('cache:00000000000000000000000000000002', 'binary_cache',
                        1, 'org:00000000000000000000000000000001',
                        'cache:00000000000000000000000000000002', 1),
                       ('registry:00000000000000000000000000000002', 'registry',
                        1, 'org:00000000000000000000000000000001',
                        'registry:00000000000000000000000000000002', 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO authorization_scope_ancestors
                     (descendant_scope_key, ancestor_scope_key, depth)
                     VALUES
                       ('cache:00000000000000000000000000000002',
                        'cache:00000000000000000000000000000002', 0),
                       ('cache:00000000000000000000000000000002',
                        'org:00000000000000000000000000000001', 1),
                       ('cache:00000000000000000000000000000002', 'instance', 2),
                       ('registry:00000000000000000000000000000002',
                        'registry:00000000000000000000000000000002', 0),
                       ('registry:00000000000000000000000000000002',
                        'org:00000000000000000000000000000001', 1),
                       ('registry:00000000000000000000000000000002', 'instance', 2)",
                    vec![],
                )
                .expecting(6),
                Statement::new(
                    "INSERT INTO binary_caches
                     (id, stable_id, org_id, slug, name, visibility, created_at,
                      scope_key, owner_scope_key)
                     VALUES (2, 'cache:00000000000000000000000000000002', 1,
                       'flat-cache', 'Flat cache', 'private', 1,
                       'cache:00000000000000000000000000000002',
                       'org:00000000000000000000000000000001')",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO registries
                     (id, stable_id, org_id, slug, created_at, scope_key, owner_scope_key)
                     VALUES (2, 'registry:00000000000000000000000000000002', 1,
                       'flat-registry', 1,
                       'registry:00000000000000000000000000000002',
                       'org:00000000000000000000000000000001')",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placements
                     (id, cache_id, name, binding_id, consumer_scope_key,
                      binding_grant_generation, prefix, kind, desired_state,
                      created_at, updated_at)
                     VALUES (3, 2, 'flat-cache', 1,
                       'org:00000000000000000000000000000001', 1, 'flat-cache/',
                       'complete', 'active', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placements
                     (id, registry_id, name, binding_id, consumer_scope_key,
                      binding_grant_generation, prefix, kind, desired_state,
                      created_at, updated_at)
                     VALUES (4, 2, 'flat-registry', 1,
                       'org:00000000000000000000000000000001', 1, 'flat-registry/',
                       'complete', 'active', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_inventory_generations
                     (cache_id, generation, owner_token, lease_expires_at,
                      state, content_digest, published_at, created_at)
                     VALUES (2, 1, 'bootstrap', 2,
                       'published', 'flat-cache-inventory', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_state
                     (cache_id, epoch, epoch_owner_token, inventory_generation)
                     VALUES (2, 0, 'bootstrap', 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_heads (cache_id, resource_version, updated_at)
                     VALUES (2, 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placement_observations
                     (placement_id, state, completeness, observed_at,
                      observation_version)
                     VALUES
                       (3, 'ready', 'complete', 1, 1),
                       (4, 'ready', 'complete', 1, 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO surface_placement_write_capabilities
                     (placement_id, placement_write_spec_version,
                      binding_id, binding_write_revision, created_at)
                     VALUES (3, 1, 1, 1, 1), (4, 1, 1, 1, 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO surface_write_authorities
                     (id, incarnation_id, cache_id, desired_placement_id,
                      desired_write_spec_version, desired_binding_write_revision,
                      desired_generation, observed_placement_id,
                      observed_write_spec_version, observed_binding_write_revision,
                      observed_generation, reconciliation_state, created_at, updated_at)
                     VALUES (3, 'flat-cache-authority', 2, 3, 1, 1, 1,
                       3, 1, 1, 1, 'ready', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_write_authorities
                     (id, incarnation_id, registry_id, desired_placement_id,
                      desired_write_spec_version, desired_binding_write_revision,
                      desired_generation, observed_placement_id,
                      observed_write_spec_version, observed_binding_write_revision,
                      observed_generation, reconciliation_state, created_at, updated_at)
                     VALUES (4, 'flat-registry-authority', 2, 4, 1, 1, 1,
                       4, 1, 1, 1, 'ready', 1, 1)",
                    vec![],
                )
                .expecting(1),
            ])
            .await
    }

    /// Installs cache and registry tickets for write-failure settlement tests.
    pub async fn install_write_failure_test_tickets(&self) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "INSERT INTO orgs
                     (id, stable_id, slug, name, created_at)
                     VALUES (1, 'org:00000000000000000000000000000001',
                       'failure', 'Failure organization', 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO authorization_scopes
                     (scope_key, kind, org_id, parent_scope_key,
                      resource_stable_id, created_at)
                     VALUES ('org:00000000000000000000000000000001',
                       'organization', 1, 'instance',
                       'org:00000000000000000000000000000001', 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO authorization_scopes
                     (scope_key, kind, org_id, parent_scope_key,
                      resource_stable_id, created_at)
                     VALUES
                       ('cache:00000000000000000000000000000001', 'binary_cache',
                        1, 'org:00000000000000000000000000000001',
                        'cache:00000000000000000000000000000001', 1),
                       ('registry:00000000000000000000000000000001', 'registry',
                        1, 'org:00000000000000000000000000000001',
                        'registry:00000000000000000000000000000001', 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO authorization_scope_ancestors
                     (descendant_scope_key, ancestor_scope_key, depth)
                     VALUES
                       ('org:00000000000000000000000000000001',
                        'org:00000000000000000000000000000001', 0),
                       ('org:00000000000000000000000000000001', 'instance', 1),
                       ('cache:00000000000000000000000000000001',
                        'cache:00000000000000000000000000000001', 0),
                       ('cache:00000000000000000000000000000001',
                        'org:00000000000000000000000000000001', 1),
                       ('cache:00000000000000000000000000000001', 'instance', 2),
                       ('registry:00000000000000000000000000000001',
                        'registry:00000000000000000000000000000001', 0),
                       ('registry:00000000000000000000000000000001',
                        'org:00000000000000000000000000000001', 1),
                       ('registry:00000000000000000000000000000001', 'instance', 2)",
                    vec![],
                )
                .expecting(8),
                Statement::new(
                    "INSERT INTO binary_caches
                     (id, stable_id, org_id, slug, name, visibility, created_at,
                      scope_key, owner_scope_key)
                     VALUES (1, 'cache:00000000000000000000000000000001', 1,
                       'failure/cache', 'Failure cache', 'private', 1,
                       'cache:00000000000000000000000000000001',
                       'org:00000000000000000000000000000001')",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO registries
                     (id, stable_id, org_id, slug, created_at, scope_key, owner_scope_key)
                     VALUES (1, 'registry:00000000000000000000000000000001', 1,
                       'failure/registry', 1,
                       'registry:00000000000000000000000000000001',
                       'org:00000000000000000000000000000001')",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO bindings
                     (id, org_id, name, kind, is_instance_default,
                      created_at, stable_id, owner_scope_key, object_bucket,
                      object_prefix, endpoint_scheme, endpoint_host_kind,
                      endpoint_host_bytes, endpoint_port, signing_region,
                      access_mode, resource_version, updated_at)
                     VALUES (1, 1, 'failure-store', 's3', 0, 1,
                       'binding:failure-store',
                       'org:00000000000000000000000000000001', 'failure-bucket', '',
                       'https', 'dns', CAST('storage.example.test' AS BLOB), 443,
                       'us-test-1', 'private', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO binding_credential_revisions
                     (binding_id, purpose, generation, secret_version_ref,
                      validation_state, validated_at, credential_fingerprint,
                      created_by, created_at)
                     VALUES
                       (1, 'write', 1, 'write-secret', 'valid', 1,
                        'write-fingerprint', 'test', 1),
                       (1, 'presign', 1, 'presign-secret', 'valid', 1,
                        'presign-fingerprint', 'test', 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO binding_credential_heads
                     (binding_id, purpose, current_generation,
                      resource_version, updated_at)
                     VALUES (1, 'presign', 1, 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO binding_write_revisions
                     (binding_id, revision, write_credential_version_ref,
                      writes_supported, conditional_writes_supported,
                      revision_fingerprint, capability_fingerprint, created_at,
                      write_credential_purpose, write_credential_generation)
                     VALUES (1, 1, 'write-secret', 1, 1,
                       'write-revision', 'write-capability', 1, 'write', 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO binding_write_observations
                     (binding_id, revision, state, validated_at,
                      observation_version)
                     VALUES (1, 1, 'valid', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO binding_consumer_scopes
                     (binding_id, consumer_scope_key, grant_generation,
                      grant_kind, state, granted_by, granted_at, resource_version)
                     VALUES (1, 'org:00000000000000000000000000000001', 1,
                       'owner', 'active',
                       'test', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placements
                     (id, cache_id, name, binding_id, consumer_scope_key,
                      binding_grant_generation, prefix, kind, desired_state,
                      created_at, updated_at)
                     VALUES (1, 1, 'cache', 1,
                       'org:00000000000000000000000000000001', 1, 'cache/',
                       'complete', 'active', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placements
                     (id, registry_id, name, binding_id, consumer_scope_key,
                      binding_grant_generation, prefix, kind, desired_state,
                      created_at, updated_at)
                     VALUES (2, 1, 'registry', 1,
                       'org:00000000000000000000000000000001', 1, 'registry/',
                       'complete', 'active', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new("INSERT INTO org_quotas (org_id) VALUES (1)", vec![]).expecting(1),
                Statement::new(
                    "INSERT INTO org_usage
                     (org_id, used_bytes, object_count, updated_at)
                     VALUES (1, 0, 0, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_inventory_generations
                     (cache_id, generation, owner_token, lease_expires_at,
                      state, content_digest, published_at, created_at)
                     VALUES (1, 1, 'bootstrap', 2,
                       'published', 'failure-inventory', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_placement_observations
                     (placement_id, state, completeness, observed_at,
                      observation_version)
                     VALUES
                       (1, 'ready', 'complete', 1, 1),
                       (2, 'ready', 'complete', 1, 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO surface_placement_write_capabilities
                     (placement_id, placement_write_spec_version,
                      binding_id, binding_write_revision, created_at)
                     VALUES (1, 1, 1, 1, 1), (2, 1, 1, 1, 1)",
                    vec![],
                )
                .expecting(2),
                Statement::new(
                    "INSERT INTO surface_write_authorities
                     (id, incarnation_id, cache_id, desired_placement_id,
                      desired_write_spec_version, desired_binding_write_revision,
                      desired_generation, observed_placement_id,
                      observed_write_spec_version, observed_binding_write_revision,
                      observed_generation, reconciliation_state, created_at, updated_at)
                     VALUES (1, 'cache-authority', 1, 1, 1, 1, 1,
                       1, 1, 1, 1, 'ready', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO surface_write_authorities
                     (id, incarnation_id, registry_id, desired_placement_id,
                      desired_write_spec_version, desired_binding_write_revision,
                      desired_generation, observed_placement_id,
                      observed_write_spec_version, observed_binding_write_revision,
                      observed_generation, reconciliation_state, created_at, updated_at)
                     VALUES (2, 'registry-authority', 1, 2, 1, 1, 1,
                       2, 1, 1, 1, 'ready', 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_state
                     (cache_id, epoch, epoch_owner_token, inventory_generation)
                     VALUES (1, 0, 'bootstrap', 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_deletion_capacity (cache_id, running_count)
                     VALUES (1, 0)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_heads (cache_id, resource_version, updated_at)
                     VALUES (1, 1, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_gc_policies
                     (cache_id, unreferenced_grace_secs, schedule_secs,
                      deletion_concurrency, retry_initial_secs, retry_max_secs,
                      retry_max_attempts, tombstone_retention_secs, resource_version)
                     VALUES (1, 604800, 86400, 4, 60, 3600, 10, 2592000, 1)",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO cache_write_tickets
                     (ticket_id, cache_id, object_key, declared_size, upload_kind,
                      placement_id, placement_resource_version,
                      placement_write_spec_version, binding_id,
                      binding_resource_version, binding_write_revision,
                      write_credential_purpose, write_credential_generation,
                      presign_credential_purpose, presign_credential_generation,
                      starting_inventory_generation, state, active_cache_slot,
                      expires_at, created_at)
                     VALUES
                       ('cache-single-pre', 1, 'single-pre', 1, 'single',
                        1, 1, 1, 1, 1, 1, 'write', 1, NULL, NULL, 1,
                        'observing', 1, 100, 1),
                       ('cache-single-post', 1, 'single-post', 1, 'single',
                        1, 1, 1, 1, 1, 1, 'write', 1, NULL, NULL, 1,
                        'active', 1, 100, 1),
                       ('cache-multipart-pre', 1, 'multipart-pre', 1, 'multipart',
                        1, 1, 1, 1, 1, 1, 'write', 1, NULL, NULL, 1,
                        'observing', 1, 100, 1),
                       ('cache-multipart-post', 1, 'multipart-post', 1, 'multipart',
                        1, 1, 1, 1, 1, 1, 'write', 1, NULL, NULL, 1,
                        'active', 1, 100, 1),
                       ('cache-presigned-pre', 1, 'presigned-pre', 1, 'presigned',
                        1, 1, 1, 1, 1, 1, 'write', 1, 'presign', 1, 1,
                        'observing', 1, 100, 1),
                       ('cache-presigned-post', 1, 'presigned-post', 1, 'presigned',
                        1, 1, 1, 1, 1, 1, 'write', 1, 'presign', 1, 1,
                        'active', 1, 100, 1)",
                    vec![],
                )
                .expecting(6),
            ])
            .await
    }

    /// Narrows the write-failure fixture to one quota-backed completing cache ticket.
    pub async fn prepare_ambiguous_recovery_test_tickets(&self) -> Result<()> {
        self.backend
            .checked_batch(&[
                Statement::new(
                    "DELETE FROM cache_write_tickets
                     WHERE ticket_id <> 'cache-multipart-post'",
                    vec![],
                )
                .expecting(5),
                Statement::new(
                    "UPDATE cache_write_tickets SET expires_at = 1000000000",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_write_tickets
                     SET state = 'completing', expires_at = 100,
                         quota_org_id = 1, quota_delta_bytes = 1,
                         quota_delta_objects = 1, quota_state = 'reserved'
                     WHERE ticket_id = 'cache-multipart-post'",
                    vec![],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE org_usage
                     SET used_bytes = 1, object_count = 1, updated_at = 100
                     WHERE org_id = 1",
                    vec![],
                )
                .expecting(1),
            ])
            .await
    }

    /// Returns settlement-only cache ticket state for recovery tests.
    pub async fn test_cache_write_ticket_settlement(
        &self,
        ticket_id: &str,
    ) -> Result<TestWriteTicketSettlement> {
        let row = self
            .backend
            .query_opt(
                "SELECT state, quota_state, active_cache_slot,
                        covered_inventory_generation, recovery_attempts, finished_at
                 FROM cache_write_tickets WHERE ticket_id = ?1",
                &vals![ticket_id],
            )
            .await?
            .context("cache write ticket disappeared")?;
        Ok(TestWriteTicketSettlement {
            state: row.get(0)?,
            quota_state: row.get(1)?,
            active_slot: row.get(2)?,
            covered_inventory_generation: row.get(3)?,
            recovery_attempts: row.get(4)?,
            finished_at: row.get(5)?,
        })
    }

    /// Returns the quota counters represented by the recovery fixture reservations.
    pub async fn test_org_usage(&self, org_id: i64) -> Result<(i64, i64)> {
        let row = self
            .backend
            .query_opt(
                "SELECT used_bytes, object_count FROM org_usage WHERE org_id = ?1",
                &vals![org_id],
            )
            .await?
            .context("organization usage disappeared")?;
        Ok((row.get(0)?, row.get(1)?))
    }

    /// Finds the cache ticket created for one injected request path.
    pub async fn test_cache_write_ticket_for_key(
        &self,
        object_key: &str,
    ) -> Result<Option<CacheWriteTicketRecord>> {
        self.backend
            .query_opt(
                "SELECT ticket_id, cache_id, object_key, declared_size, observed_final_size,
                        uploaded_size, upload_kind, placement_id, placement_resource_version,
                        placement_write_spec_version, binding_id,
                        binding_resource_version, binding_write_revision,
                        write_credential_purpose, write_credential_generation,
                        presign_credential_purpose, presign_credential_generation,
                        starting_inventory_generation, covered_inventory_generation,
                        backend_upload_id, state, expires_at, resource_version,
                        prior_object_size, prior_object_hash, prior_object_etag,
                        intended_object_hash
                 FROM cache_write_tickets WHERE cache_id = 1 AND object_key = ?1",
                &vals![object_key],
            )
            .await?
            .map(|row| row_to_cache_write_ticket(&row))
            .transpose()
    }
}
