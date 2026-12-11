//! Configuration mutations in the caches capability.

use super::*;

impl Database {
    /// The committed cache-stack expression for a registry, parsed.
    ///
    /// Returns the stored stack ([`aos_registry_format::stack::StackNode`]) when the
    /// registry's committed `registry.toml` carried a `[caches]` stack at index
    /// time, or `None` when it declared no cache stack.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure, or when the stored stack JSON
    /// fails to parse (an internal-consistency error — the indexer only ever
    /// stores well-formed JSON).
    pub async fn registry_cache_stack(
        &self,
        registry_id: i64,
    ) -> Result<Option<aos_registry_format::stack::StackNode>> {
        let json: Option<String> = self
            .backend
            .query_opt(
                "SELECT cache_stack FROM registry_index WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .context("loading registry cache stack")?
            .map(|row| row.get::<Option<String>>(0))
            .transpose()?
            .flatten();
        match json {
            Some(json) => Ok(Some(aos_registry_format::stack::StackNode::from_json(
                &json,
            )?)),
            None => Ok(None),
        }
    }

    // -- managed caches ------------------------------------------------------

    /// Create a managed cache; returns its new id.
    ///
    /// `org_id` is `None` for an instance-level standalone cache.
    /// Storage is not selected here. Zero or more explicit placements may be
    /// attached after creation, and writes remain disabled until a reconciled
    /// authority names exactly one complete placement.
    ///
    /// # Errors
    ///
    /// Returns an error for a duplicate slug or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_binary_cache(
        &self,
        org_id: Option<i64>,
        slug: &str,
        name: &str,
        visibility: &str,
        priority: i64,
        compression: &str,
        want_mass_query: bool,
    ) -> Result<i64> {
        if org_id.is_none() {
            aos_hub_model::domain::iam::validate_org_slug(slug).map_err(|error| {
                anyhow::anyhow!("invalid standalone cache slug '{slug}': {error}")
            })?;
        }
        if self.binary_cache_by_slug(slug).await?.is_some() {
            bail!("a cache already exists at '{slug}'");
        }
        // Resource locators are unique across registries and caches so browse
        // links and control-plane lookup cannot become ambiguous.
        if self.registry_by_slug(slug).await?.is_some() {
            bail!(
                "a registry already exists at '{slug}' (slugs are unique across registries and caches)"
            );
        }
        let created_at = unix_now();
        let owner_scope_key = match org_id {
            Some(org_id) => {
                self.org_by_id(org_id)
                    .await?
                    .with_context(|| format!("no org with id {org_id}"))?
                    .stable_id
            }
            None => "instance".to_string(),
        };
        let incarnation = uuid::Uuid::new_v4();
        let cache_id = portable_relational_id(incarnation);
        let stable_id = format!("cache:{}", incarnation.simple());
        self.backend
            .checked_batch(&[
                Statement::new(
                    "INSERT INTO authorization_scopes
                     (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                     VALUES (?1, 'binary_cache', ?2, ?3, ?1, ?4)",
                    vals![stable_id, org_id, owner_scope_key, created_at],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO authorization_scope_ancestors
                     (descendant_scope_key, ancestor_scope_key, depth)
                     VALUES (?1, ?1, 0)",
                    vals![stable_id],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO authorization_scope_ancestors
                     (descendant_scope_key, ancestor_scope_key, depth)
                     SELECT ?1, ancestor_scope_key, depth + 1
                       FROM authorization_scope_ancestors
                      WHERE descendant_scope_key = ?2",
                    vals![stable_id, owner_scope_key],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO binary_caches
                     (id, stable_id, org_id, slug, name, visibility,
                      priority, compression, want_mass_query, created_at, scope_key,
                      owner_scope_key)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?2, ?11)",
                    vals![
                        cache_id,
                        stable_id,
                        org_id,
                        slug,
                        name,
                        visibility,
                        priority,
                        compression,
                        want_mass_query,
                        created_at,
                        owner_scope_key,
                    ],
                )
                .expecting(1),
            ])
            .await?;
        self.initialize_new_cache_gc_topology(cache_id, created_at)
            .await
            .context("initializing cache GC topology")?;
        Ok(cache_id)
    }

    /// Creates a binary cache with its authorization scope and initial GC
    /// topology and atomically commits its reviewed control plan in one checked
    /// SQL batch (`CTL-2`, `CTL-5`).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid/duplicate slug, an expired or consumed
    /// plan, or database failure.
    pub async fn apply_create_binary_cache_plan(
        &self,
        cache: &BinaryCache,
        commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        if cache.org_id.is_none() {
            aos_hub_model::domain::iam::validate_org_slug(&cache.slug).map_err(|error| {
                anyhow::anyhow!("invalid standalone cache slug '{}': {error}", cache.slug)
            })?;
        }
        if self.binary_cache_by_slug(&cache.slug).await?.is_some() {
            bail!("a cache already exists at '{}'", cache.slug);
        }
        if self.registry_by_slug(&cache.slug).await?.is_some() {
            bail!(
                "a registry already exists at '{}' (slugs are unique across registries and caches)",
                cache.slug
            );
        }
        let plan_commit = Self::atomic_commit_topology_plan_statement(commit)?;
        let mut statements = vec![
            plan_commit,
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES (?1, 'binary_cache', ?2, ?3, ?1, ?4)",
                vals![
                    cache.stable_id,
                    cache.org_id,
                    cache.owner_scope_key,
                    cache.created_at
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scope_ancestors
                 (descendant_scope_key, ancestor_scope_key, depth)
                 VALUES (?1, ?1, 0)",
                vals![cache.stable_id],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scope_ancestors
                 (descendant_scope_key, ancestor_scope_key, depth)
                 SELECT ?1, ancestor_scope_key, depth + 1
                   FROM authorization_scope_ancestors
                  WHERE descendant_scope_key = ?2",
                vals![cache.stable_id, cache.owner_scope_key],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO binary_caches
                 (id, stable_id, org_id, slug, name, visibility,
                  priority, compression, want_mass_query, created_at, scope_key,
                  owner_scope_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?2, ?11)",
                vals![
                    cache.id,
                    cache.stable_id,
                    cache.org_id,
                    cache.slug,
                    cache.name,
                    cache.visibility,
                    cache.priority,
                    cache.compression,
                    cache.want_mass_query,
                    cache.created_at,
                    cache.owner_scope_key,
                ],
            )
            .expecting(1),
        ];
        statements.extend(Self::new_cache_gc_topology_statements(
            cache.id,
            cache.created_at,
        )?);
        self.backend.checked_batch(&statements).await
    }

    /// Update a cache's mutable fields. Returns `false` if no cache has `id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_binary_cache(
        &self,
        id: i64,
        name: &str,
        visibility: &str,
        priority: i64,
        compression: &str,
        want_mass_query: bool,
    ) -> Result<bool> {
        let n = self
            .backend
            .execute(
                "UPDATE binary_caches SET name = ?2, visibility = ?3, priority = ?4,
                 compression = ?5, want_mass_query = ?6
                 WHERE id = ?1
                   AND (?3 = 'public' OR NOT EXISTS (
                     SELECT 1 FROM routes r
                     WHERE r.cache_id = ?1 AND r.enabled = 1
                       AND r.access_policy_kind = 'public'))",
                &vals![id, name, visibility, priority, compression, want_mass_query],
            )
            .await?;
        Ok(n > 0)
    }

    /// Soft-delete a cache (tombstone with a purge deadline). Returns `false` if
    /// no live cache has `id`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn soft_delete_binary_cache(&self, id: i64, purge_after: i64) -> Result<bool> {
        let n = self
            .backend
            .execute(
                "UPDATE binary_caches SET deleted_at = ?2, purge_after = ?3
                 WHERE id = ?1 AND deleted_at IS NULL
                   AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.cache_id = ?1 AND (ticket.active_cache_slot = 1 OR
                       (ticket.state = 'completed'
                         AND ticket.covered_inventory_generation IS NULL)))
                   AND NOT EXISTS (SELECT 1 FROM direct_upload_sessions session
                     WHERE session.state NOT IN ('committed', 'aborted')
                       AND (session.cache_id = ?1
                         OR session.cache_ticket_id IN (
                           SELECT ticket_id FROM cache_write_tickets WHERE cache_id = ?1)))",
                &vals![id, unix_now(), purge_after],
            )
            .await?;
        Ok(n > 0)
    }

    /// Hard-delete a cache row, cascading its links/policy/roots/objects/usage/runs.
    ///
    /// Terminal direct-upload history referencing this cache is retired inside
    /// the same transaction before deleting the cache row. Non-terminal direct
    /// upload sessions remain a hard deletion blocker.
    ///
    /// Does not remove the cache's surface content on the storage backend (that
    /// lives outside SQL). Returns `false` if no cache has `id`.
    ///
    /// # Errors
    ///
    /// Returns an error if active direct uploads or write tickets block
    /// deletion, or on database failure.
    pub async fn delete_binary_cache(&self, id: i64) -> Result<bool> {
        use crate::db::direct_upload::cleanup;

        let Some(scope_key) = self
            .backend
            .query_opt(
                "SELECT scope_key FROM binary_caches WHERE id = ?1",
                &vals![id],
            )
            .await?
            .map(|row| row.get::<String>(0))
            .transpose()?
        else {
            return Ok(false);
        };

        let active_direct = self
            .backend
            .query_opt(
                &format!(
                    "SELECT 1 FROM direct_upload_sessions s
                     WHERE s.state NOT IN ('committed', 'aborted')
                       AND ({})
                     LIMIT 1",
                    cleanup::CACHE_SESSION_FILTER
                ),
                &vals![id, scope_key],
            )
            .await?
            .is_some();
        if active_direct {
            bail!("cannot delete binary cache while direct upload sessions are active");
        }

        let no_active_direct =
            cleanup::no_active_direct_sessions_guard(cleanup::CACHE_SESSION_FILTER);
        let cache_guard = format!(
            "id = ?1 AND scope_key = ?2
               AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                 WHERE ticket.cache_id = ?1 AND (ticket.active_cache_slot = 1 OR
                   (ticket.state = 'completed'
                     AND ticket.covered_inventory_generation IS NULL)))
               AND {no_active_direct}
               AND NOT EXISTS (SELECT 1 FROM native_direct_uploads n
                 WHERE n.state NOT IN ('committed', 'aborted')
                   AND (n.session_id IN (
                     SELECT ticket_id FROM cache_write_tickets WHERE cache_id = ?1)
                     OR n.materialization_placement_id IN (
                       SELECT id FROM surface_placements WHERE cache_id = ?1)))"
        );

        let mut statements = vec![
            Statement::new(
                format!("UPDATE binary_caches SET updated_at = updated_at WHERE {cache_guard}"),
                vals![id, scope_key],
            )
            .expecting(1),
        ];
        statements.extend(cleanup::delete_terminal_direct_upload_sessions_statements(
            cleanup::CACHE_SESSION_FILTER,
            None,
            &vals![id, scope_key],
        ));
        statements.push(
            Statement::new(
                "DELETE FROM native_direct_uploads
                 WHERE state IN ('committed', 'aborted')
                   AND (session_id IN (
                     SELECT ticket_id FROM cache_write_tickets WHERE cache_id = ?1)
                     OR materialization_placement_id IN (
                       SELECT id FROM surface_placements WHERE cache_id = ?1))",
                vals![id],
            )
            .unchecked(),
        );
        // Retire terminal write tickets and write authorities before deleting
        // placements and the cache row: both carry non-cascading FKs onto
        // surface_placements / binary_caches.
        statements.push(
            Statement::new(
                "DELETE FROM cache_write_tickets
                 WHERE cache_id = ?1 AND active_cache_slot IS NULL",
                vals![id],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "DELETE FROM surface_write_authorities WHERE cache_id = ?1",
                vals![id],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "DELETE FROM surface_placements WHERE cache_id = ?1",
                vals![id],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                format!("DELETE FROM binary_caches WHERE {cache_guard}"),
                vals![id, scope_key],
            )
            .expecting(1),
        );
        statements.push(
            Statement::new(
                "UPDATE authorization_scopes SET retired_at = ?2
                  WHERE scope_key = ?1 AND kind = 'binary_cache' AND retired_at IS NULL",
                vals![scope_key, unix_now()],
            )
            .expecting(1),
        );

        self.backend.checked_batch(&statements).await?;
        Ok(true)
    }
}
