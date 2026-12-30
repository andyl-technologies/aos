//! Configuration mutations in the registries capability.

use super::*;

impl Database {
    /// Reports whether every required placement has exact evidence for a class.
    ///
    /// An empty object class is complete. This lets a minimal loose-object Git
    /// publication advance directly to its pointer phase while retaining the
    /// same all-placements requirement for every class member that exists.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid class vocabulary or database failure.
    pub async fn registry_publication_class_is_complete(
        &self,
        publication_id: &str,
        object_kind: &str,
    ) -> Result<bool> {
        if !matches!(object_kind, "immutable" | "mutable_pointer") {
            bail!("invalid publication object kind");
        }
        let row = self
            .backend
            .query_opt(
                "SELECT 1 FROM registry_publications pub
                 WHERE pub.publication_id = ?1
                   AND EXISTS (SELECT 1 FROM registry_publication_placements pp
                     WHERE pp.publication_id = pub.publication_id
                       AND pp.required = 1)
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publication_objects po
                     JOIN registry_publication_placements pp
                       ON pp.publication_id = po.publication_id AND pp.required = 1
                     WHERE po.publication_id = pub.publication_id
                       AND po.object_kind = ?2
                       AND NOT EXISTS (SELECT 1 FROM object_placements presence
                         WHERE presence.surface_object_id = po.surface_object_id
                           AND presence.placement_id = pp.placement_id
                           AND presence.state = 'present'
                           AND presence.observed_hash = po.expected_hash
                           AND presence.observed_size = po.expected_size))",
                &vals![publication_id, object_kind],
            )
            .await?;
        Ok(row.is_some())
    }

    /// Promotes the declared mutable object identities after all pointer bytes verify.
    ///
    /// Publication placement watermarks are cleared before this method is used,
    /// so current-publication readers fail closed throughout the transition.
    ///
    /// # Errors
    ///
    /// Returns an error unless every required mutable object is present exactly
    /// and the publication is writing pointers, or on database failure.
    pub async fn promote_registry_publication_mutable_objects(
        &self,
        publication_id: &str,
    ) -> Result<()> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let expected: i64 = self
            .backend
            .query_opt(
                "SELECT COUNT(*) FROM registry_publication_objects
                 WHERE publication_id = ?1 AND object_kind = 'mutable_pointer'",
                &vals![publication_id],
            )
            .await?
            .context("publication object count disappeared")?
            .get(0)?;
        if expected <= 0 {
            bail!("publication has no mutable pointers");
        }
        let now = unix_now();
        // Verify completeness once inside the promoting transaction using the
        // composite `(publication_id, object_kind, surface_object_id)` index,
        // then apply set-based JOIN updates that only touch rows whose values
        // actually need updating.
        let completeness_guard = Statement::new(
            "UPDATE registry_publications
             SET mutation_version = mutation_version
             WHERE publication_id = ?1
               AND state = 'writing_pointers'
               AND EXISTS (
                 SELECT 1 FROM registry_publication_placements pp
                 WHERE pp.publication_id = ?1 AND pp.required = 1)
               AND EXISTS (
                 SELECT 1 FROM registry_publication_objects po
                 WHERE po.publication_id = ?1 AND po.object_kind = 'mutable_pointer')
               AND NOT EXISTS (
                 SELECT 1 FROM registry_publication_objects po
                 JOIN registry_publication_placements pp
                   ON pp.publication_id = po.publication_id AND pp.required = 1
                 WHERE po.publication_id = ?1
                   AND po.object_kind = 'mutable_pointer'
                   AND NOT EXISTS (
                     SELECT 1 FROM object_placements presence
                     WHERE presence.surface_object_id = po.surface_object_id
                       AND presence.placement_id = pp.placement_id
                       AND presence.state = 'present'
                       AND presence.observed_hash = po.expected_hash
                       AND presence.observed_size = po.expected_size))",
            vals![publication_id],
        )
        .expecting(1);

        let (update_objects, update_placements) = match self.backend.dialect() {
            crate::dialect::Dialect::Mysql => (
                Statement::new(
                    "UPDATE surface_objects
                     JOIN registry_publication_objects po
                       ON po.publication_id = ?1
                      AND po.object_kind = 'mutable_pointer'
                      AND surface_objects.id = po.surface_object_id
                     SET surface_objects.content_hash = po.expected_hash,
                         surface_objects.size = po.expected_size,
                         surface_objects.mutable_publication_id = ?1,
                         surface_objects.updated_at = ?2,
                         surface_objects.resource_version = surface_objects.resource_version + 1
                     WHERE surface_objects.content_hash IS NULL
                        OR surface_objects.content_hash <> po.expected_hash
                        OR surface_objects.size IS NULL
                        OR surface_objects.size <> po.expected_size
                        OR surface_objects.mutable_publication_id IS NULL
                        OR surface_objects.mutable_publication_id <> ?1",
                    vals![publication_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE object_placements
                     JOIN registry_publication_objects declared
                       ON declared.publication_id = ?1
                      AND declared.object_kind = 'mutable_pointer'
                      AND object_placements.surface_object_id = declared.surface_object_id
                     JOIN surface_objects obj
                       ON obj.id = declared.surface_object_id
                     SET object_placements.catalog_object_resource_version = obj.resource_version
                     WHERE obj.mutable_publication_id = ?1
                       AND obj.content_hash = declared.expected_hash
                       AND obj.size = declared.expected_size
                       AND object_placements.state = 'present'
                       AND object_placements.observed_hash = declared.expected_hash
                       AND object_placements.observed_size = declared.expected_size
                       AND (object_placements.catalog_object_resource_version IS NULL
                            OR object_placements.catalog_object_resource_version <> obj.resource_version)",
                    vals![publication_id],
                )
                .unchecked(),
            ),
            crate::dialect::Dialect::Postgres | crate::dialect::Dialect::Sqlite => (
                Statement::new(
                    "UPDATE surface_objects
                     SET content_hash = po.expected_hash,
                         size = po.expected_size,
                         mutable_publication_id = ?1,
                         updated_at = ?2,
                         resource_version = surface_objects.resource_version + 1
                     FROM registry_publication_objects po
                     WHERE po.publication_id = ?1
                       AND po.object_kind = 'mutable_pointer'
                       AND surface_objects.id = po.surface_object_id
                       AND (surface_objects.content_hash IS NULL
                            OR surface_objects.content_hash <> po.expected_hash
                            OR surface_objects.size IS NULL
                            OR surface_objects.size <> po.expected_size
                            OR surface_objects.mutable_publication_id IS NULL
                            OR surface_objects.mutable_publication_id <> ?1)",
                    vals![publication_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE object_placements
                     SET catalog_object_resource_version = obj.resource_version
                     FROM registry_publication_objects declared
                     JOIN surface_objects obj
                       ON obj.id = declared.surface_object_id
                     WHERE declared.publication_id = ?1
                       AND declared.object_kind = 'mutable_pointer'
                       AND obj.mutable_publication_id = ?1
                       AND obj.content_hash = declared.expected_hash
                       AND obj.size = declared.expected_size
                       AND object_placements.surface_object_id = declared.surface_object_id
                       AND object_placements.state = 'present'
                       AND object_placements.observed_hash = declared.expected_hash
                       AND object_placements.observed_size = declared.expected_size
                       AND (object_placements.catalog_object_resource_version IS NULL
                            OR object_placements.catalog_object_resource_version <> obj.resource_version)",
                    vals![publication_id],
                )
                .unchecked(),
            ),
        };

        let postcondition = Statement::new(
            "UPDATE registry_publications
             SET mutation_version = mutation_version
             WHERE publication_id = ?1
               AND state = 'writing_pointers'
               AND NOT EXISTS (
                 SELECT 1 FROM registry_publication_objects po
                 JOIN surface_objects obj ON obj.id = po.surface_object_id
                 WHERE po.publication_id = ?1
                   AND po.object_kind = 'mutable_pointer'
                   AND (obj.mutable_publication_id IS NULL
                        OR obj.mutable_publication_id <> ?1
                        OR obj.content_hash IS NULL
                        OR obj.content_hash <> po.expected_hash
                        OR obj.size IS NULL
                        OR obj.size <> po.expected_size))",
            vals![publication_id],
        )
        .expecting(1);

        self.backend
            .checked_batch(&[
                completeness_guard,
                update_objects,
                update_placements,
                postcondition,
            ])
            .await?;
        Ok(())
    }

    /// Attaches one same-registry, content-exact object snapshot to a preparing publication.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity/content, incompatible ownership/state, or database failure.
    pub async fn set_registry_publication_object(
        &self,
        input: &SetRegistryPublicationObject,
    ) -> Result<RegistryPublicationObjectRecord> {
        validate_key_bytes(&input.publication_id, "publication id", 64)?;
        validate_key_bytes(&input.expected_hash, "publication object hash", 128)?;
        if !matches!(input.object_kind.as_str(), "immutable" | "mutable_pointer")
            || input.expected_size < 0
        {
            bail!("publication object kind/size is invalid");
        }
        // Serialize manifest mutation against the publication row before the
        // child write. The child INSERT rechecks `preparing`, so a freeze that
        // wins after this fence makes the mutation fail closed; a crash after
        // the bump merely leaves a harmless skipped version.
        self.backend
            .execute(
                "UPDATE registry_publications
                 SET mutation_version = mutation_version + 1,
                     last_activity_at = CASE
                       WHEN last_activity_at IS NULL OR last_activity_at < ?2 THEN ?2
                       ELSE last_activity_at
                     END
                 WHERE publication_id = ?1 AND state = 'preparing'",
                &vals![input.publication_id, unix_now()],
            )
            .await?;
        let affected = self.backend.execute(
            "INSERT INTO registry_publication_objects
             (publication_id, registry_id, surface_object_id, object_kind, expected_hash, expected_size)
             SELECT pub.publication_id, pub.registry_id, o.id, ?3, ?4, ?5
             FROM registry_publications pub JOIN surface_objects o
               ON o.registry_id = pub.registry_id
             WHERE pub.publication_id = ?1 AND o.id = ?2 AND pub.state = 'preparing'
               AND o.lifecycle_state = 'active' AND o.object_kind = ?3
               AND (?3 = 'mutable_pointer'
                 OR (o.content_hash = ?4 AND o.size = ?5))
             ON CONFLICT(publication_id, surface_object_id) DO UPDATE SET
               object_kind = excluded.object_kind, expected_hash = excluded.expected_hash,
               expected_size = excluded.expected_size",
            &vals![input.publication_id, input.surface_object_id, input.object_kind,
                input.expected_hash, input.expected_size],
        ).await?;
        let _ = affected;
        let record = RegistryPublicationObjectRecord {
            publication_id: input.publication_id.clone(),
            registry_id: self
                .backend
                .query_opt(
                    "SELECT registry_id FROM registry_publications WHERE publication_id = ?1",
                    &vals![input.publication_id],
                )
                .await?
                .context("publication disappeared")?
                .get(0)?,
            surface_object_id: input.surface_object_id,
            object_kind: input.object_kind.clone(),
            expected_hash: input.expected_hash.clone(),
            expected_size: input.expected_size,
        };
        let exact = self
            .backend
            .query_opt(
                "SELECT 1 FROM registry_publication_objects po
             JOIN registry_publications pub ON pub.publication_id = po.publication_id
             WHERE po.publication_id = ?1 AND po.surface_object_id = ?2
               AND pub.state = 'preparing'
               AND object_kind = ?3 AND expected_hash = ?4 AND expected_size = ?5",
                &vals![
                    input.publication_id,
                    input.surface_object_id,
                    input.object_kind,
                    input.expected_hash,
                    input.expected_size
                ],
            )
            .await?;
        if exact.is_none() {
            bail!("publication object must exactly match an active object on the same registry");
        }
        Ok(record)
    }

    /// Advances a publication state by compare-and-set without a SQL publish
    /// lease fence.
    ///
    /// Prefer [`Self::advance_registry_publication_fenced`] when a durable
    /// `publish_leases` row guards pointer-phase transitions.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid transition, unmet required placements,
    /// stale state, or database failure.
    pub async fn advance_registry_publication(
        &self,
        publication_id: &str,
        expected_state: &str,
        next_state: &str,
        at: i64,
    ) -> Result<bool> {
        self.advance_registry_publication_fenced(
            publication_id,
            expected_state,
            next_state,
            at,
            None,
        )
        .await
    }

    /// Advances a publication state by compare-and-set, optionally fenced by a
    /// live `publish_leases` row (`PUB-P1` / `CO-1`).
    ///
    /// When `lease_token` is `Some(token)`, pointer-phase transitions require
    /// an unexpired `publish_leases` row matching `(registry_id, token)` with
    /// `deadline > at` inside the committing SQL transaction. Terminal
    /// transitions (`ready`, `failed`, `retired`) also remove any leftover
    /// `registry_publication_manifest_sessions` row (`PUB-M4`).
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid transition, malformed lease token,
    /// unmet required placements, or database failure.
    pub async fn advance_registry_publication_fenced(
        &self,
        publication_id: &str,
        expected_state: &str,
        next_state: &str,
        at: i64,
        lease_token: Option<&str>,
    ) -> Result<bool> {
        let valid = matches!(
            (expected_state, next_state),
            ("preparing", "writing_pointers")
                | ("preparing", "failed")
                | ("writing_pointers", "ready")
                | ("writing_pointers", "failed")
                | ("failed", "retired")
                | ("ready", "retired")
        );
        if !valid {
            bail!("invalid publication state transition {expected_state}->{next_state}");
        }
        let token_incarnation = match lease_token {
            Some(token) => {
                validate_key_bytes(token, "publication lease token", 128)?;
                Some(crate::db::claim_token_incarnation(token)?.to_string())
            }
            None => None,
        };
        let pub_inc_key =
            crate::db::publication_restore::publication_incarnation_config_key(publication_id);

        if expected_state == "preparing" && next_state == "writing_pointers" {
            let Some(pub_row) = self
                .backend
                .query_opt(
                    "SELECT registry_id FROM registry_publications WHERE publication_id = ?1",
                    &vals![publication_id],
                )
                .await?
            else {
                return Ok(false);
            };
            let registry_id: i64 = pub_row.get(0)?;
            // Lock the owning registry row so concurrent pointer-phase
            // transitions and lease takeovers on the same registry serialize
            // under READ COMMITTED, and enforce post-restore incarnation
            // fencing (`PUB-D1`) alongside lease/stage/authority guards.
            let registry_guard = if let Some(inc) = token_incarnation.as_deref() {
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at
                      WHERE id = ?1
                        AND NOT EXISTS (
                          SELECT 1 FROM instance_config
                           WHERE config_key = 'restore_reconciliation_pending'
                             AND value IN ('1', 'true', 'on')
                        )
                        AND COALESCE(
                          (SELECT value FROM instance_config WHERE config_key = ?2),
                          '0'
                        ) = COALESCE(
                          (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                          '0'
                        )
                        AND COALESCE(
                          (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                          '0'
                        ) = ?3",
                    vals![registry_id, pub_inc_key.as_str(), inc],
                )
                .expecting(1)
            } else {
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at
                      WHERE id = ?1
                        AND NOT EXISTS (
                          SELECT 1 FROM instance_config
                           WHERE config_key = 'restore_reconciliation_pending'
                             AND value IN ('1', 'true', 'on')
                        )
                        AND COALESCE(
                          (SELECT value FROM instance_config WHERE config_key = ?2),
                          '0'
                        ) = COALESCE(
                          (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                          '0'
                        )",
                    vals![registry_id, pub_inc_key.as_str()],
                )
                .expecting(1)
            };
            let update_stmt = if let Some(token) = lease_token {
                Statement::new(
                    "UPDATE registry_publications
                     SET state = 'writing_pointers',
                         last_activity_at = CASE
                           WHEN last_activity_at IS NULL OR last_activity_at < ?4 THEN ?4
                           ELSE last_activity_at
                         END
                     WHERE publication_id = ?1 AND registry_id = ?2
                       AND state = 'preparing'
                       AND EXISTS (
                         SELECT 1 FROM publish_leases pl
                          WHERE pl.registry_id = ?2
                            AND pl.holder_token_id = ?3
                            AND pl.deadline > ?4)
                       AND NOT EXISTS (
                         SELECT 1 FROM (
                           SELECT registry_id, publication_id, state
                           FROM registry_publications
                         ) other_pub
                         WHERE other_pub.registry_id = ?2
                           AND other_pub.publication_id <> ?1
                           AND other_pub.state = 'writing_pointers')
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_releases sibling_stage
                         WHERE sibling_stage.registry_id = ?2
                           AND sibling_stage.state = 'releasing'
                           AND (sibling_stage.publication_id IS NULL
                             OR (sibling_stage.publication_id <> ?1
                               AND NOT EXISTS (
                                 SELECT 1 FROM (
                                   SELECT publication_id, state, completed_at
                                   FROM registry_publications
                                 ) sibling_pub
                                 WHERE sibling_pub.publication_id = sibling_stage.publication_id
                                   AND (sibling_pub.state = 'ready'
                                     OR (sibling_pub.state = 'retired'
                                       AND sibling_pub.completed_at IS NOT NULL))))))
                       AND NOT EXISTS (
                         SELECT 1 FROM surface_write_authorities auth
                         WHERE auth.registry_id = ?2
                           AND (auth.reconciliation_state <> 'ready'
                             OR auth.observed_generation IS NULL
                             OR auth.observed_generation <> auth.desired_generation
                             OR auth.observed_placement_id <> auth.desired_placement_id))
                       AND NOT EXISTS (
                         SELECT 1 FROM registry_publication_manifest_sessions session
                         WHERE session.publication_id = ?1
                           AND session.state <> 'sealed')
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_release_revisions revision
                         JOIN staged_releases stage
                           ON stage.registry_id = revision.registry_id
                          AND stage.stage_id = revision.stage_id
                         WHERE revision.publication_id = ?1
                           AND (revision.revision <> stage.current_revision
                             OR stage.state <> 'releasing'))",
                    vals![publication_id, registry_id, token, at],
                )
                .expecting(1)
            } else {
                Statement::new(
                    "UPDATE registry_publications
                     SET state = 'writing_pointers',
                         last_activity_at = CASE
                           WHEN last_activity_at IS NULL OR last_activity_at < ?3 THEN ?3
                           ELSE last_activity_at
                         END
                     WHERE publication_id = ?1 AND registry_id = ?2
                       AND state = 'preparing'
                       AND NOT EXISTS (
                         SELECT 1 FROM (
                           SELECT registry_id, publication_id, state
                           FROM registry_publications
                         ) other_pub
                         WHERE other_pub.registry_id = ?2
                           AND other_pub.publication_id <> ?1
                           AND other_pub.state = 'writing_pointers')
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_releases sibling_stage
                         WHERE sibling_stage.registry_id = ?2
                           AND sibling_stage.state = 'releasing'
                           AND (sibling_stage.publication_id IS NULL
                             OR (sibling_stage.publication_id <> ?1
                               AND NOT EXISTS (
                                 SELECT 1 FROM (
                                   SELECT publication_id, state, completed_at
                                   FROM registry_publications
                                 ) sibling_pub
                                 WHERE sibling_pub.publication_id = sibling_stage.publication_id
                                   AND (sibling_pub.state = 'ready'
                                     OR (sibling_pub.state = 'retired'
                                       AND sibling_pub.completed_at IS NOT NULL))))))
                       AND NOT EXISTS (
                         SELECT 1 FROM surface_write_authorities auth
                         WHERE auth.registry_id = ?2
                           AND (auth.reconciliation_state <> 'ready'
                             OR auth.observed_generation IS NULL
                             OR auth.observed_generation <> auth.desired_generation
                             OR auth.observed_placement_id <> auth.desired_placement_id))
                       AND NOT EXISTS (
                         SELECT 1 FROM registry_publication_manifest_sessions session
                         WHERE session.publication_id = ?1
                           AND session.state <> 'sealed')
                       AND NOT EXISTS (
                         SELECT 1 FROM staged_release_revisions revision
                         JOIN staged_releases stage
                           ON stage.registry_id = revision.registry_id
                          AND stage.stage_id = revision.stage_id
                         WHERE revision.publication_id = ?1
                           AND (revision.revision <> stage.current_revision
                             OR stage.state <> 'releasing'))",
                    vals![publication_id, registry_id, at],
                )
                .expecting(1)
            };

            let batch_result = self
                .backend
                .checked_batch(&[registry_guard, update_stmt])
                .await;
            return match batch_result {
                Ok(()) => Ok(true),
                Err(error) => {
                    let message = format!("{error:#}");
                    if message.contains("checked batch expected")
                        || message.contains("checked lock group expected")
                    {
                        Ok(false)
                    } else {
                        Err(error)
                    }
                }
            };
        }

        let update_stmt = if let Some(token) = lease_token {
            let inc = token_incarnation.as_deref().unwrap_or("0");
            Statement::new(
                "UPDATE registry_publications SET state = ?3,
                   completed_at = CASE WHEN ?3 IN ('ready','failed') THEN ?4 ELSE completed_at END,
                   retired_at = CASE WHEN ?3 = 'retired' THEN ?4 ELSE retired_at END
                 WHERE publication_id = ?1 AND state = ?2
                   AND NOT EXISTS (
                     SELECT 1 FROM instance_config
                      WHERE config_key = 'restore_reconciliation_pending'
                        AND value IN ('1', 'true', 'on')
                   )
                   AND COALESCE(
                     (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                     '0'
                   ) = ?6
                   AND (?3 <> 'ready' OR COALESCE(
                     (SELECT value FROM instance_config WHERE config_key = ?7),
                     '0'
                   ) = ?6)
                   AND EXISTS (
                     SELECT 1 FROM publish_leases pl
                      WHERE pl.registry_id = registry_publications.registry_id
                        AND pl.holder_token_id = ?5
                        AND pl.deadline > ?4)
                   AND (?3 <> 'ready' OR (EXISTS (
                     SELECT 1 FROM registry_publication_placements pp
                     WHERE pp.publication_id = ?1 AND pp.required = 1)
                     AND NOT EXISTS (
                       SELECT 1 FROM registry_publication_placements pp
                       JOIN surface_placement_effective p ON p.id = pp.placement_id
                       WHERE pp.publication_id = ?1 AND pp.required = 1
                         AND (pp.state <> 'ready'
                           OR p.mutable_publication_id <> ?1
                           OR p.mutable_publication_id IS NULL))))
                   AND (?3 <> 'retired' OR NOT EXISTS (
                     SELECT 1 FROM registry_publication_state ps
                     WHERE ps.current_publication_id = ?1))",
                vals![
                    publication_id,
                    expected_state,
                    next_state,
                    at,
                    token,
                    inc,
                    pub_inc_key.as_str()
                ],
            )
            .expecting(1)
        } else {
            Statement::new(
                "UPDATE registry_publications SET state = ?3,
                   completed_at = CASE WHEN ?3 IN ('ready','failed') THEN ?4 ELSE completed_at END,
                   retired_at = CASE WHEN ?3 = 'retired' THEN ?4 ELSE retired_at END
                 WHERE publication_id = ?1 AND state = ?2
                   AND (?3 <> 'ready' OR (
                     NOT EXISTS (
                       SELECT 1 FROM instance_config
                        WHERE config_key = 'restore_reconciliation_pending'
                          AND value IN ('1', 'true', 'on')
                     )
                     AND COALESCE(
                       (SELECT value FROM instance_config WHERE config_key = ?5),
                       '0'
                     ) = COALESCE(
                       (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                       '0'
                     )
                     AND EXISTS (
                       SELECT 1 FROM registry_publication_placements pp
                       WHERE pp.publication_id = ?1 AND pp.required = 1)
                     AND NOT EXISTS (
                       SELECT 1 FROM registry_publication_placements pp
                       JOIN surface_placement_effective p ON p.id = pp.placement_id
                       WHERE pp.publication_id = ?1 AND pp.required = 1
                         AND (pp.state <> 'ready'
                           OR p.mutable_publication_id <> ?1
                           OR p.mutable_publication_id IS NULL))))
                   AND (?3 <> 'retired' OR NOT EXISTS (
                     SELECT 1 FROM registry_publication_state ps
                     WHERE ps.current_publication_id = ?1))",
                vals![
                    publication_id,
                    expected_state,
                    next_state,
                    at,
                    pub_inc_key.as_str()
                ],
            )
            .expecting(1)
        };

        let cleanup_session = Statement::new(
            "DELETE FROM registry_publication_manifest_sessions
              WHERE publication_id = ?1",
            vals![publication_id],
        )
        .unchecked();
        let cleanup_incarnation = Statement::new(
            "DELETE FROM instance_config WHERE config_key = ?1",
            vals![pub_inc_key],
        )
        .unchecked();
        let batch_result = self
            .backend
            .checked_batch(&[update_stmt, cleanup_session, cleanup_incarnation])
            .await;
        match batch_result {
            Ok(()) => Ok(true),
            Err(error) => {
                let message = format!("{error:#}");
                if message.contains("checked batch expected")
                    || message.contains("checked lock group expected")
                {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Fails an incomplete publication and every frozen placement atomically.
    ///
    /// A placement whose mutable pointers may have advanced remains failed and
    /// therefore ineligible for reads until reconciliation restores a complete
    /// ready publication. The method never rewinds a publication watermark and
    /// drops any associated `registry_publication_manifest_sessions` row
    /// (`PUB-M4`).
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed id, a terminal publication, or a
    /// database failure.
    pub async fn fail_registry_publication(&self, publication_id: &str, at: i64) -> Result<()> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let pub_inc_key =
            crate::db::publication_restore::publication_incarnation_config_key(publication_id);
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE registry_publications
                     SET state = 'failed', completed_at = ?2
                     WHERE publication_id = ?1
                       AND state IN ('preparing', 'writing_pointers')
                       AND NOT EXISTS (SELECT 1 FROM staged_releases stage
                         WHERE stage.publication_id = ?1 AND stage.state = 'releasing')",
                    vals![publication_id, at],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE registry_publication_placements
                     SET state = 'failed', observed_at = ?2
                     WHERE publication_id = ?1",
                    vals![publication_id, at],
                )
                .unchecked(),
                // Clear both pending and finalized watermark references held by
                // this uncommitted failing publication so no placement ever
                // advertises a failed publication and subsequent retries or new
                // publications are never deadlocked.
                Statement::new(
                    "UPDATE registry_placement_publication_watermarks
                     SET pending_publication_id = NULL,
                         mutable_publication_id = NULL,
                         observed_at = ?2,
                         resource_version = resource_version + 1
                     WHERE pending_publication_id = ?1
                        OR mutable_publication_id = ?1",
                    vals![publication_id, at],
                )
                .unchecked(),
                // PUB-M4: Drop any associated manifest admission session so
                // failed sessions never leak indefinitely.
                Statement::new(
                    "DELETE FROM registry_publication_manifest_sessions
                     WHERE publication_id = ?1",
                    vals![publication_id],
                )
                .unchecked(),
                Statement::new(
                    "DELETE FROM instance_config WHERE config_key = ?1",
                    vals![pub_inc_key],
                )
                .unchecked(),
            ])
            .await
    }

    /// Fails up to `limit` abandoned incomplete publications older than
    /// `cutoff` using the current wall clock for publish-lease checks (`PUB-P5`).
    ///
    /// # Errors
    ///
    /// Returns an error for an out-of-range limit or a database failure.
    pub async fn fail_abandoned_registry_publications(
        &self,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        self.fail_abandoned_registry_publications_at(unix_now(), cutoff, limit)
            .await
    }

    /// Fails up to `limit` abandoned `preparing` or `writing_pointers`
    /// publications created at or before `cutoff` (`PUB-P5`).
    ///
    /// Publications bound to a `releasing` staged release or guarded by an
    /// unexpired `publish_leases` row at `now` are never failed. Each
    /// candidate is re-validated under the owning `registries` row lock so
    /// concurrent commits or lease renewals cannot race with recovery.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid clock or limit, or on database failure.
    pub async fn fail_abandoned_registry_publications_at(
        &self,
        now: i64,
        cutoff: i64,
        limit: i64,
    ) -> Result<u64> {
        if now < 0 {
            bail!("abandoned publication recovery time must be non-negative");
        }
        if !(1..=super::retention_prune::MAX_PRUNE_BATCH_SIZE).contains(&limit) {
            bail!(
                "abandoned publication recovery limit must be between 1 and {}",
                super::retention_prune::MAX_PRUNE_BATCH_SIZE
            );
        }
        let current_incarnation = self.deployment_incarnation().await?;
        let inc_lease_prefix = format!("inc:{current_incarnation}:");
        let inc_lease_expr = match self.backend.dialect() {
            crate::dialect::Dialect::Mysql => "CONCAT(?4, pub.publication_id)",
            crate::dialect::Dialect::Postgres | crate::dialect::Dialect::Sqlite => {
                "(?4 || pub.publication_id)"
            }
        };
        let rows = self
            .backend
            .query(
                &format!(
                    "SELECT pub.publication_id, pub.registry_id
                       FROM registry_publications pub
                      WHERE pub.state IN ('preparing', 'writing_pointers')
                        AND COALESCE(pub.last_activity_at, pub.created_at) <= ?1
                        AND NOT EXISTS (
                          SELECT 1 FROM staged_releases stage
                           WHERE stage.publication_id = pub.publication_id
                             AND stage.state = 'releasing'
                        )
                        AND NOT EXISTS (
                          SELECT 1 FROM publish_leases pl
                           WHERE pl.registry_id = pub.registry_id
                             AND pl.deadline > ?2
                             AND (pub.state = 'writing_pointers'
                               OR pl.holder_token_id = pub.publication_id
                               OR pl.holder_token_id = {inc_lease_expr})
                        )
                        AND NOT EXISTS (
                          SELECT 1 FROM registry_publication_manifest_sessions ms
                           WHERE ms.publication_id = pub.publication_id
                             AND (ms.lease_expires_at > ?2 OR ms.updated_at > ?1)
                        )
                        AND NOT EXISTS (
                          SELECT 1 FROM direct_upload_sessions dus
                           WHERE dus.publication_id = pub.publication_id
                             AND (dus.state NOT IN ('committed', 'aborted')
                               OR dus.updated_at > ?1)
                        )
                      ORDER BY COALESCE(pub.last_activity_at, pub.created_at), pub.publication_id
                      LIMIT ?3"
                ),
                &vals![cutoff, now, limit, inc_lease_prefix.as_str()],
            )
            .await?;
        if rows.is_empty() {
            return Ok(0);
        }

        let mut failed = 0_u64;
        for row in &rows {
            let publication_id: String = row.get(0)?;
            let registry_id: i64 = row.get(1)?;
            let pub_inc_key =
                crate::db::publication_restore::publication_incarnation_config_key(&publication_id);
            let inc_lease_token = crate::db::format_incarnation_publish_lease_token(
                current_incarnation,
                &publication_id,
            )
            .unwrap_or_else(|_| publication_id.clone());
            let batch_result = self
                .backend
                .checked_batch(&[
                    Statement::new(
                        "UPDATE registries SET updated_at = updated_at WHERE id = ?1",
                        vals![registry_id],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE registry_publications
                            SET state = 'failed', completed_at = ?3
                          WHERE publication_id = ?1
                            AND registry_id = ?2
                            AND state IN ('preparing', 'writing_pointers')
                            AND COALESCE(last_activity_at, created_at) <= ?4
                            AND NOT EXISTS (
                              SELECT 1 FROM staged_releases stage
                               WHERE stage.publication_id = ?1
                                 AND stage.state = 'releasing'
                            )
                            AND NOT EXISTS (
                              SELECT 1 FROM publish_leases pl
                               WHERE pl.registry_id = ?2
                                 AND pl.deadline > ?3
                                 AND (registry_publications.state = 'writing_pointers'
                                   OR pl.holder_token_id = ?1
                                   OR pl.holder_token_id = ?5)
                            )
                            AND NOT EXISTS (
                              SELECT 1 FROM registry_publication_manifest_sessions ms
                               WHERE ms.publication_id = ?1
                                 AND (ms.lease_expires_at > ?3 OR ms.updated_at > ?4)
                            )
                            AND NOT EXISTS (
                              SELECT 1 FROM direct_upload_sessions dus
                               WHERE dus.publication_id = ?1
                                 AND (dus.state NOT IN ('committed', 'aborted')
                                   OR dus.updated_at > ?4)
                            )",
                        vals![
                            publication_id,
                            registry_id,
                            now,
                            cutoff,
                            inc_lease_token.as_str()
                        ],
                    )
                    .expecting(1),
                    Statement::new(
                        "UPDATE registry_publication_placements
                            SET state = 'failed', observed_at = ?2
                          WHERE publication_id = ?1",
                        vals![publication_id, now],
                    )
                    .unchecked(),
                    Statement::new(
                        "UPDATE registry_placement_publication_watermarks
                            SET pending_publication_id = NULL,
                                mutable_publication_id = NULL,
                                observed_at = ?2,
                                resource_version = resource_version + 1
                          WHERE pending_publication_id = ?1
                             OR mutable_publication_id = ?1",
                        vals![publication_id, now],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM registry_publication_manifest_sessions
                          WHERE publication_id = ?1",
                        vals![publication_id],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM publish_leases
                          WHERE registry_id = ?1
                            AND (holder_token_id = ?2 OR holder_token_id = ?4)
                            AND deadline <= ?3",
                        vals![registry_id, publication_id, now, inc_lease_token.as_str()],
                    )
                    .unchecked(),
                    Statement::new(
                        "DELETE FROM instance_config WHERE config_key = ?1",
                        vals![pub_inc_key],
                    )
                    .unchecked(),
                ])
                .await;
            match batch_result {
                Ok(()) => failed = failed.saturating_add(1),
                Err(error) => {
                    let message = format!("{error:#}");
                    if !message.contains("checked batch expected")
                        && !message.contains("checked lock group expected")
                    {
                        return Err(error);
                    }
                }
            }
        }
        Ok(failed)
    }

    /// Atomically marks a `writing_pointers` publication `ready` and promotes
    /// it to the registry's authoritative current head in one checked batch.
    ///
    /// Prefer [`Self::commit_ready_registry_publication_fenced`] when a durable
    /// `publish_leases` row guards pointer-phase transitions.
    ///
    /// # Errors
    ///
    /// Returns an error if the publication is not in `writing_pointers`, if any
    /// required placement is not `ready` with its watermark pointing at
    /// `publication_id`, if the head CAS (`expected_state_version`) is stale,
    /// or on database failure.
    pub async fn commit_ready_registry_publication(
        &self,
        registry_id: i64,
        publication_id: &str,
        expected_state_version: i64,
        at: i64,
    ) -> Result<RegistryPublicationStateRecord> {
        self.commit_ready_registry_publication_fenced(
            registry_id,
            publication_id,
            expected_state_version,
            at,
            None,
        )
        .await
    }

    /// Atomically marks a `writing_pointers` publication `ready`, promotes it
    /// to the registry's authoritative current head, retires superseded `ready`
    /// heads, cleans up its manifest session (`PUB-M4`), and — when
    /// `lease_token` is supplied — fences the commit on a live `publish_leases`
    /// row (`PUB-P1` / `CO-1`) and releases that lease in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the publication is not in `writing_pointers`, if the
    /// publish lease is missing/expired/owned by another holder, if any
    /// required placement is not `ready` with its watermark pointing at
    /// `publication_id`, if the head CAS (`expected_state_version`) is stale,
    /// or on database failure.
    pub async fn commit_ready_registry_publication_fenced(
        &self,
        registry_id: i64,
        publication_id: &str,
        expected_state_version: i64,
        at: i64,
        lease_token: Option<&str>,
    ) -> Result<RegistryPublicationStateRecord> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let token_incarnation = match lease_token {
            Some(token) => {
                validate_key_bytes(token, "publication lease token", 128)?;
                Some(crate::db::claim_token_incarnation(token)?.to_string())
            }
            None => None,
        };
        let pub_inc_key =
            crate::db::publication_restore::publication_incarnation_config_key(publication_id);

        let registry_guard = if let Some(inc) = token_incarnation.as_deref() {
            Statement::new(
                "UPDATE registries SET updated_at = updated_at
                  WHERE id = ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = ?2),
                      '0'
                    ) = COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?3",
                vals![registry_id, pub_inc_key.as_str(), inc],
            )
            .expecting(1)
        } else {
            Statement::new(
                "UPDATE registries SET updated_at = updated_at
                  WHERE id = ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = ?2),
                      '0'
                    ) = COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    )",
                vals![registry_id, pub_inc_key.as_str()],
            )
            .expecting(1)
        };

        let mark_ready = if let Some(token) = lease_token {
            Statement::new(
                "UPDATE registry_publications
                 SET state = 'ready', completed_at = ?3
                 WHERE publication_id = ?1 AND registry_id = ?2
                   AND state = 'writing_pointers'
                   AND EXISTS (
                     SELECT 1 FROM publish_leases pl
                      WHERE pl.registry_id = ?2
                        AND pl.holder_token_id = ?4
                        AND pl.deadline > ?3)
                   AND EXISTS (
                     SELECT 1 FROM registry_publication_placements pp
                     WHERE pp.publication_id = ?1 AND pp.required = 1)
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_write_authorities auth
                     WHERE auth.registry_id = ?2
                       AND (auth.reconciliation_state <> 'ready'
                         OR auth.observed_generation IS NULL
                         OR auth.observed_generation <> auth.desired_generation
                         OR auth.observed_placement_id <> auth.desired_placement_id))
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publication_placements pp
                     JOIN surface_placement_effective p ON p.id = pp.placement_id
                     WHERE pp.publication_id = ?1 AND pp.required = 1
                       AND (pp.state <> 'ready'
                         OR p.mutable_publication_id <> ?1
                         OR p.mutable_publication_id IS NULL))",
                vals![publication_id, registry_id, at, token],
            )
            .expecting(1)
        } else {
            Statement::new(
                "UPDATE registry_publications
                 SET state = 'ready', completed_at = ?3
                 WHERE publication_id = ?1 AND registry_id = ?2
                   AND state = 'writing_pointers'
                   AND EXISTS (
                     SELECT 1 FROM registry_publication_placements pp
                     WHERE pp.publication_id = ?1 AND pp.required = 1)
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_write_authorities auth
                     WHERE auth.registry_id = ?2
                       AND (auth.reconciliation_state <> 'ready'
                         OR auth.observed_generation IS NULL
                         OR auth.observed_generation <> auth.desired_generation
                         OR auth.observed_placement_id <> auth.desired_placement_id))
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publication_placements pp
                     JOIN surface_placement_effective p ON p.id = pp.placement_id
                     WHERE pp.publication_id = ?1 AND pp.required = 1
                       AND (pp.state <> 'ready'
                         OR p.mutable_publication_id <> ?1
                         OR p.mutable_publication_id IS NULL))",
                vals![publication_id, registry_id, at],
            )
            .expecting(1)
        };

        let mut statements = vec![
            // Serialize commit against concurrent lease takeover and pointer
            // phase transitions under READ COMMITTED and enforce `PUB-D1`
            // incarnation fencing.
            registry_guard,
            mark_ready,
            Statement::new(
                "UPDATE registry_publication_state
                 SET current_publication_id = ?2,
                     next_ordinal = CASE WHEN next_ordinal <= (SELECT ordinal
                       FROM registry_publications WHERE publication_id = ?2)
                       THEN (SELECT ordinal + 1 FROM registry_publications WHERE publication_id = ?2)
                       ELSE next_ordinal END,
                     resource_version = resource_version + 1,
                     updated_at = ?4
                 WHERE registry_id = ?1 AND resource_version = ?3 AND EXISTS (
                   SELECT 1 FROM registry_publications pub
                   WHERE pub.publication_id = ?2 AND pub.registry_id = ?1 AND pub.state = 'ready'
                     AND ((registry_publication_state.current_publication_id IS NULL
                           AND pub.parent_publication_id IS NULL)
                       OR (pub.parent_publication_id = registry_publication_state.current_publication_id
                         AND pub.ordinal > (SELECT current.ordinal FROM registry_publications current
                           WHERE current.publication_id = registry_publication_state.current_publication_id)))
                     AND EXISTS (SELECT 1 FROM registry_publication_placements pp
                       WHERE pp.publication_id = pub.publication_id AND pp.required = 1)
                     AND NOT EXISTS (SELECT 1 FROM registry_publication_placements pp
                       JOIN surface_placement_effective p ON p.id = pp.placement_id
                       WHERE pp.publication_id = pub.publication_id AND pp.required = 1
                         AND (pp.state <> 'ready'
                           OR p.mutable_publication_id <> pub.publication_id
                           OR p.mutable_publication_id IS NULL)))",
                vals![registry_id, publication_id, expected_state_version, at],
            )
            .expecting(1),
            // Atomically retire any previous ready head publication for this
            // registry in the same transaction so only one publication head
            // remains `ready`.
            Statement::new(
                "UPDATE registry_publications
                 SET state = 'retired',
                     retired_at = CASE WHEN completed_at IS NOT NULL AND ?3 < completed_at
                       THEN completed_at ELSE ?3 END
                 WHERE registry_id = ?1
                   AND publication_id <> ?2
                   AND state = 'ready'",
                vals![registry_id, publication_id, at],
            )
            .unchecked(),
            Statement::new(
                "UPDATE registry_publication_placements
                 SET state = 'retired', observed_at = ?3
                 WHERE registry_id = ?1
                   AND publication_id <> ?2
                   AND state = 'ready'
                   AND EXISTS (
                     SELECT 1 FROM registry_publications pub
                     WHERE pub.publication_id = registry_publication_placements.publication_id
                       AND pub.state = 'retired')",
                vals![registry_id, publication_id, at],
            )
            .unchecked(),
            // PUB-M4: Drop any manifest admission session row once committed.
            Statement::new(
                "DELETE FROM registry_publication_manifest_sessions
                 WHERE publication_id = ?1",
                vals![publication_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM instance_config WHERE config_key = ?1",
                vals![pub_inc_key],
            )
            .unchecked(),
        ];

        if let Some(token) = lease_token {
            statements.push(
                Statement::new(
                    "DELETE FROM publish_leases
                     WHERE registry_id = ?1 AND holder_token_id = ?2",
                    vals![registry_id, token],
                )
                .unchecked(),
            );
        }

        self.backend.checked_batch(&statements).await?;
        self.registry_publication_state(registry_id)
            .await?
            .context("publication state disappeared")
    }

    /// Compare-and-sets the one authoritative current ready publication for a
    /// registry, atomically retiring any superseded `ready` head (`PUB-P4`) and
    /// cleaning up any leftover manifest session (`PUB-M4`).
    ///
    /// # Errors
    ///
    /// Returns an error for a stale version, non-ready/cross-registry
    /// publication, or database failure.
    pub async fn set_current_registry_publication(
        &self,
        registry_id: i64,
        publication_id: &str,
        expected_version: Option<i64>,
    ) -> Result<RegistryPublicationStateRecord> {
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT registry_id, current_publication_id, next_ordinal,
                resource_version, updated_at
             FROM registry_publication_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
        {
            let current: Option<String> = row.get(1)?;
            let version: i64 = row.get(3)?;
            if current.as_deref() == Some(publication_id)
                && expected_version.is_none_or(|expected| expected == version)
            {
                return Ok(RegistryPublicationStateRecord {
                    registry_id: row.get(0)?,
                    current_publication_id: current,
                    next_ordinal: row.get(2)?,
                    resource_version: version,
                    updated_at: row.get(4)?,
                });
            }
        }
        let now = unix_now();
        let head_stmt = if let Some(version) = expected_version {
            Statement::new(
                "UPDATE registry_publication_state SET current_publication_id = ?2,
                next_ordinal = CASE WHEN next_ordinal <= (SELECT ordinal
                  FROM registry_publications WHERE publication_id = ?2)
                  THEN (SELECT ordinal + 1 FROM registry_publications WHERE publication_id = ?2)
                  ELSE next_ordinal END,
                resource_version = resource_version + 1, updated_at = ?4
             WHERE registry_id = ?1 AND resource_version = ?3 AND EXISTS (
               SELECT 1 FROM registry_publications pub
               WHERE pub.publication_id = ?2 AND pub.registry_id = ?1 AND pub.state = 'ready'
                 AND ((registry_publication_state.current_publication_id IS NULL
                       AND pub.parent_publication_id IS NULL)
                   OR (pub.parent_publication_id = registry_publication_state.current_publication_id
                     AND pub.ordinal > (SELECT current.ordinal FROM registry_publications current
                       WHERE current.publication_id = registry_publication_state.current_publication_id)))
                 AND EXISTS (SELECT 1 FROM registry_publication_placements pp
                   WHERE pp.publication_id = pub.publication_id AND pp.required = 1)
                 AND NOT EXISTS (SELECT 1 FROM registry_publication_placements pp
                   JOIN surface_placement_effective p ON p.id = pp.placement_id
                   WHERE pp.publication_id = pub.publication_id AND pp.required = 1
                     AND (pp.state <> 'ready'
                       OR p.mutable_publication_id <> pub.publication_id
                       OR p.mutable_publication_id IS NULL)))",
                vals![registry_id, publication_id, version, now],
            )
            .expecting(1)
        } else {
            Statement::new(
                "INSERT INTO registry_publication_state
             (registry_id, current_publication_id, next_ordinal, updated_at)
             SELECT ?1, pub.publication_id, pub.ordinal + 1, ?3
             FROM registry_publications pub
             WHERE pub.publication_id = ?2 AND pub.registry_id = ?1 AND pub.state = 'ready'
               AND pub.parent_publication_id IS NULL
               AND EXISTS (SELECT 1 FROM registry_publication_placements pp
                 WHERE pp.publication_id = pub.publication_id AND pp.required = 1)
               AND NOT EXISTS (SELECT 1 FROM registry_publication_placements pp
                 JOIN surface_placement_effective p ON p.id = pp.placement_id
                 WHERE pp.publication_id = pub.publication_id AND pp.required = 1
                   AND (pp.state <> 'ready'
                     OR p.mutable_publication_id <> pub.publication_id
                     OR p.mutable_publication_id IS NULL))",
                vals![registry_id, publication_id, now],
            )
            .expecting(1)
        };
        let batch_result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at WHERE id = ?1",
                    vals![registry_id],
                )
                .expecting(1),
                head_stmt,
                // PUB-P4: Atomically retire superseded ready heads on fallback
                // head promotion too, matching `commit_ready_registry_publication`.
                Statement::new(
                    "UPDATE registry_publications
                     SET state = 'retired',
                         retired_at = CASE WHEN completed_at IS NOT NULL AND ?3 < completed_at
                           THEN completed_at ELSE ?3 END
                     WHERE registry_id = ?1
                       AND publication_id <> ?2
                       AND state = 'ready'",
                    vals![registry_id, publication_id, now],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE registry_publication_placements
                     SET state = 'retired', observed_at = ?3
                     WHERE registry_id = ?1
                       AND publication_id <> ?2
                       AND state = 'ready'
                       AND EXISTS (
                         SELECT 1 FROM registry_publications pub
                         WHERE pub.publication_id = registry_publication_placements.publication_id
                           AND pub.state = 'retired')",
                    vals![registry_id, publication_id, now],
                )
                .unchecked(),
                Statement::new(
                    "DELETE FROM registry_publication_manifest_sessions
                     WHERE publication_id = ?1",
                    vals![publication_id],
                )
                .unchecked(),
            ])
            .await;
        if let Err(error) = batch_result {
            let message = format!("{error:#}");
            if message.contains("checked batch expected")
                || message.contains("checked lock group expected")
            {
                bail!(
                    "current publication CAS is stale or publication is not ready on this registry"
                );
            }
            return Err(error);
        }
        let row = self
            .backend
            .query_opt(
                "SELECT registry_id, current_publication_id, next_ordinal, resource_version, updated_at
                 FROM registry_publication_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .context("publication state disappeared")?;
        Ok(RegistryPublicationStateRecord {
            registry_id: row.get(0)?,
            current_publication_id: row.get(1)?,
            next_ordinal: row.get(2)?,
            resource_version: row.get(3)?,
            updated_at: row.get(4)?,
        })
    }

    /// Returns the authoritative publication head for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn registry_publication_state(
        &self,
        registry_id: i64,
    ) -> Result<Option<RegistryPublicationStateRecord>> {
        self.backend
            .query_opt(
                "SELECT registry_id, current_publication_id, next_ordinal,
                        resource_version, updated_at
                 FROM registry_publication_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .map(|row| {
                Ok(RegistryPublicationStateRecord {
                    registry_id: row.get(0)?,
                    current_publication_id: row.get(1)?,
                    next_ordinal: row.get(2)?,
                    resource_version: row.get(3)?,
                    updated_at: row.get(4)?,
                })
            })
            .transpose()
    }

    /// Verifies that `publication_id` still holds the active pointer-mutation
    /// fence for `registry_id` (`PUB-P6` / `PUB-A1`).
    ///
    /// Executes atomically under the owning `registries` row lock:
    /// - When `lease_token` is supplied, requires and renews an unexpired
    ///   `publish_leases` row matching `(registry_id, lease_token)`.
    /// - Requires `publication_id` to remain in `'writing_pointers'`.
    /// - Requires `publication_id`'s frozen `parent_publication_id` to still
    ///   equal `registry_publication_state.current_publication_id` (no newer
    ///   publication has committed).
    /// - Requires any `surface_write_authorities` row for `registry_id` to be
    ///   reconciled `'ready'` at its current generation.
    ///
    /// # Errors
    ///
    /// Returns an error if the lease expired or moved to another holder, the
    /// publication left `writing_pointers`, a newer head committed, write
    /// authority is reconciling, or the database fails.
    pub async fn verify_registry_publication_pointer_fence(
        &self,
        publication_id: &str,
        registry_id: i64,
        lease_token: Option<&str>,
        now: i64,
    ) -> Result<()> {
        validate_key_bytes(publication_id, "publication id", 64)?;
        let token_incarnation = match lease_token {
            Some(token) => {
                validate_key_bytes(token, "publication lease token", 128)?;
                Some(crate::db::claim_token_incarnation(token)?.to_string())
            }
            None => None,
        };
        let pub_inc_key =
            crate::db::publication_restore::publication_incarnation_config_key(publication_id);
        let mut statements = Vec::with_capacity(3);
        let registry_guard = if let Some(inc) = token_incarnation.as_deref() {
            Statement::new(
                "UPDATE registries SET updated_at = updated_at
                  WHERE id = ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = ?2),
                      '0'
                    ) = COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    ) = ?3",
                vals![registry_id, pub_inc_key.as_str(), inc],
            )
            .expecting(1)
        } else {
            Statement::new(
                "UPDATE registries SET updated_at = updated_at
                  WHERE id = ?1
                    AND NOT EXISTS (
                      SELECT 1 FROM instance_config
                       WHERE config_key = 'restore_reconciliation_pending'
                         AND value IN ('1', 'true', 'on')
                    )
                    AND COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = ?2),
                      '0'
                    ) = COALESCE(
                      (SELECT value FROM instance_config WHERE config_key = 'deployment_incarnation'),
                      '0'
                    )",
                vals![registry_id, pub_inc_key.as_str()],
            )
            .expecting(1)
        };
        statements.push(registry_guard);
        if let Some(token) = lease_token {
            let renewed_deadline = now
                .checked_add(aos_hub_model::storage::LEASE_TTL_SECS)
                .context("publication lease deadline overflowed")?;
            statements.push(
                Statement::new(
                    "UPDATE publish_leases
                     SET deadline = CASE WHEN deadline > ?3 THEN deadline ELSE ?3 END
                     WHERE registry_id = ?1
                       AND holder_token_id = ?2
                       AND deadline > ?4",
                    vals![registry_id, token, renewed_deadline, now],
                )
                .expecting(1),
            );
        }
        statements.push(
            Statement::new(
                "UPDATE registry_publications
                 SET mutation_version = mutation_version
                 WHERE publication_id = ?1
                   AND registry_id = ?2
                   AND state = 'writing_pointers'
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_write_authorities auth
                     WHERE auth.registry_id = ?2
                       AND (auth.reconciliation_state <> 'ready'
                         OR auth.observed_generation IS NULL
                         OR auth.observed_generation <> auth.desired_generation
                         OR auth.observed_placement_id <> auth.desired_placement_id))
                   AND NOT EXISTS (
                     SELECT 1 FROM registry_publication_state ps
                     WHERE ps.registry_id = ?2
                       AND NOT ((ps.current_publication_id IS NULL
                           AND registry_publications.parent_publication_id IS NULL)
                         OR ps.current_publication_id = registry_publications.parent_publication_id))",
                vals![publication_id, registry_id],
            )
            .expecting(1),
        );
        self.backend
            .checked_batch(&statements)
            .await
            .context("publication pointer fence is stale, superseded, or unleased")
    }

    /// Records verified read-after-write presence of one restored mutable
    /// pointer belonging to the previous committed head publication (`PUB-P2`).
    ///
    /// Succeeds only while `previous_publication_id` remains the authoritative
    /// `'ready'` head (`registry_publication_state.current_publication_id`) and
    /// the observed `(observed_hash, observed_size)` matches the frozen
    /// manifest declaration for `(previous_publication_id, surface_object_id)`.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed inputs, mismatched digest/size, a
    /// superseded head, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_restored_publication_pointer_presence(
        &self,
        previous_publication_id: &str,
        surface_object_id: i64,
        placement_id: i64,
        observed_hash: &str,
        observed_size: i64,
        observed_etag: Option<&str>,
        observed_at: i64,
    ) -> Result<()> {
        validate_key_bytes(previous_publication_id, "previous publication id", 64)?;
        validate_key_bytes(observed_hash, "observed hash", 128)?;
        if observed_size < 0 {
            bail!("restored pointer size cannot be negative");
        }
        if let Some(etag) = observed_etag {
            validate_key_bytes(etag, "observed etag", 255)?;
        }
        let Some(pub_row) = self
            .backend
            .query_opt(
                "SELECT registry_id FROM registry_publications WHERE publication_id = ?1",
                &vals![previous_publication_id],
            )
            .await?
        else {
            bail!("previous head publication does not exist");
        };
        let registry_id: i64 = pub_row.get(0)?;
        self.backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at WHERE id = ?1",
                    vals![registry_id],
                )
                .expecting(1),
                Statement::new(
                    "INSERT INTO object_placements
                     (surface_object_id, cache_id, registry_id, placement_id, state,
                      observed_hash, observed_size, etag,
                      observed_inventory_generation, observed_at,
                      catalog_object_resource_version)
                     SELECT po.surface_object_id, NULL, po.registry_id, p.id, 'present',
                            ?4, ?5, ?6, 1, ?7, obj.resource_version
                     FROM registry_publication_objects po
                     JOIN registry_publications pub
                       ON pub.publication_id = po.publication_id
                      AND pub.registry_id = po.registry_id
                     JOIN registry_publication_state ps
                       ON ps.registry_id = pub.registry_id
                      AND ps.current_publication_id = pub.publication_id
                     JOIN surface_objects obj
                       ON obj.id = po.surface_object_id
                      AND obj.registry_id = po.registry_id
                     JOIN surface_placements p
                       ON p.id = ?3 AND p.registry_id = po.registry_id
                     WHERE po.publication_id = ?1
                       AND po.surface_object_id = ?2
                       AND po.object_kind = 'mutable_pointer'
                       AND pub.state = 'ready'
                       AND po.expected_hash = ?4
                       AND po.expected_size = ?5
                     ON CONFLICT(surface_object_id, placement_id) DO UPDATE SET
                       state = 'present',
                       observed_hash = excluded.observed_hash,
                       observed_size = excluded.observed_size,
                       etag = excluded.etag,
                       observed_at = excluded.observed_at,
                       catalog_object_resource_version = excluded.catalog_object_resource_version",
                    vals![
                        previous_publication_id,
                        surface_object_id,
                        placement_id,
                        observed_hash,
                        observed_size,
                        observed_etag,
                        observed_at
                    ],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE surface_objects
                     SET content_hash = ?3,
                         size = ?4,
                         mutable_publication_id = ?2,
                         updated_at = ?5
                     WHERE id = ?1
                       AND registry_id = ?6
                       AND object_kind = 'mutable_pointer'
                       AND EXISTS (
                         SELECT 1 FROM registry_publication_state ps
                         WHERE ps.registry_id = ?6
                           AND ps.current_publication_id = ?2)",
                    vals![
                        surface_object_id,
                        previous_publication_id,
                        observed_hash,
                        observed_size,
                        observed_at,
                        registry_id
                    ],
                )
                .expecting(1),
            ])
            .await
            .context("restored pointer presence does not match current ready head")
    }

    /// Reinstates a placement's publication watermark to `previous_publication_id`
    /// after a failed publication's pointers have been restored and verified
    /// (`PUB-P2`).
    ///
    /// Executes atomically under the owning `registries` lock and succeeds only
    /// when `failed_publication_id` is `'failed'`, no publication is currently
    /// in `'writing_pointers'`, `previous_publication_id` is still the `'ready'`
    /// head, and every object of `previous_publication_id` has verified
    /// `object_placements` presence on `placement_id`.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed IDs or database failure. Returns
    /// `Ok(false)` when any precondition is not satisfied.
    pub async fn restore_registry_placement_watermark(
        &self,
        registry_id: i64,
        placement_id: i64,
        failed_publication_id: &str,
        previous_publication_id: &str,
        observed_at: i64,
    ) -> Result<bool> {
        validate_key_bytes(failed_publication_id, "failed publication id", 64)?;
        validate_key_bytes(previous_publication_id, "previous publication id", 64)?;
        let result = self
            .backend
            .checked_batch(&[
                Statement::new(
                    "UPDATE registries SET updated_at = updated_at WHERE id = ?1",
                    vals![registry_id],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE registry_placement_publication_watermarks
                     SET mutable_publication_id = ?4,
                         pending_publication_id = NULL,
                         observed_at = ?5,
                         resource_version = resource_version + 1
                     WHERE placement_id = ?2
                       AND registry_id = ?1
                       AND pending_publication_id IS NULL
                       AND EXISTS (
                         SELECT 1 FROM registry_publications failed_pub
                         WHERE failed_pub.publication_id = ?3
                           AND failed_pub.registry_id = ?1
                           AND failed_pub.state = 'failed')
                       AND NOT EXISTS (
                         SELECT 1 FROM registry_publications active_pub
                         WHERE active_pub.registry_id = ?1
                           AND active_pub.state = 'writing_pointers')
                       AND EXISTS (
                         SELECT 1 FROM registry_publication_state ps
                         JOIN registry_publications prev_pub
                           ON prev_pub.publication_id = ps.current_publication_id
                          AND prev_pub.registry_id = ps.registry_id
                         WHERE ps.registry_id = ?1
                           AND ps.current_publication_id = ?4
                           AND prev_pub.state = 'ready')
                       AND EXISTS (
                         SELECT 1 FROM registry_publication_objects
                         WHERE publication_id = ?4)
                       AND NOT EXISTS (
                         SELECT 1 FROM registry_publication_objects po
                         WHERE po.publication_id = ?4
                           AND NOT EXISTS (
                             SELECT 1 FROM object_placements op
                             WHERE op.surface_object_id = po.surface_object_id
                               AND op.placement_id = ?2
                               AND op.state = 'present'
                               AND op.observed_hash = po.expected_hash
                               AND op.observed_size = po.expected_size))",
                    vals![
                        registry_id,
                        placement_id,
                        failed_publication_id,
                        previous_publication_id,
                        observed_at
                    ],
                )
                .expecting(1),
            ])
            .await;
        match result {
            Ok(()) => Ok(true),
            Err(error) => {
                let message = format!("{error:#}");
                if message.contains("checked batch expected")
                    || message.contains("checked lock group expected")
                {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
        }
    }
}
