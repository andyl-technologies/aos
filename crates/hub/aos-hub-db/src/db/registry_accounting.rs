//! Shared logical accounting for positively verified registry publications.
//!
//! A versioned origin is written only by a fresh publication placeholder or
//! standalone mirror insertion. Legacy catalogue rows never acquire an inferred
//! charge from placement, hash, time or provider observations.

use anyhow::{Context as _, Result, ensure};

use crate::backend::CheckedStatement;

use super::Database;

/// Retains the logical charge independently of placement loss or copy retirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceObjectUsageRecord {
    /// Catalogue object whose logical bytes were verified by a registry publisher.
    pub surface_object_id: i64,
    /// Original charged organization, or an unowned registry.
    pub org_id: Option<i64>,
    /// Exact currently charged logical byte length.
    pub accounted_bytes: i64,
    /// Optimistic version of the accounting identity.
    pub resource_version: i64,
    /// Time of the most recent successful accounting transaction.
    pub updated_at: i64,
}

impl SurfaceObjectUsageRecord {
    /// Checks a retained charge without inferring any provider or deletion effect.
    ///
    /// # Errors
    /// Returns an error for malformed identities, negative bytes or invalid clocks.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.surface_object_id > 0
                && self.org_id.is_none_or(|id| id > 0)
                && self.accounted_bytes >= 0
                && self.resource_version > 0
                && self.updated_at > 0,
            "surface object usage is invalid"
        );
        Ok(())
    }
}

/// Asserts that every immutable object of a registry publication is present on
/// every required placement before mutable pointers advance.
pub(crate) const IMMUTABLE_BARRIER: &str = "
  EXISTS (SELECT 1 FROM registry_publication_placements required
    WHERE required.publication_id = ?1 AND required.required = 1)
  AND NOT EXISTS (
    SELECT 1 FROM registry_publication_objects object
    JOIN registry_publication_placements required
      ON required.publication_id = object.publication_id AND required.required = 1
    WHERE object.publication_id = ?1 AND object.object_kind = 'immutable'
      AND NOT EXISTS (SELECT 1 FROM object_placements presence
        WHERE presence.surface_object_id = object.surface_object_id
          AND presence.placement_id = required.placement_id AND presence.state = 'present'
          AND presence.observed_hash = object.expected_hash AND presence.observed_size = object.expected_size
          AND EXISTS (SELECT 1 FROM surface_objects catalogue
            WHERE catalogue.id = object.surface_object_id AND catalogue.lifecycle_state = 'active'
              AND catalogue.content_hash = object.expected_hash AND catalogue.size = object.expected_size
              AND catalogue.resource_version = presence.catalog_object_resource_version)
          AND (presence.provider_version IS NOT NULL OR EXISTS (
            SELECT 1 FROM direct_upload_sessions source
            JOIN direct_upload_completion_receipts receipt ON receipt.session_id = source.session_id
            WHERE source.session_id = presence.direct_upload_session_id
              AND source.state = 'committed' AND source.surface_object_id = presence.surface_object_id))
          AND presence.etag IS NOT NULL
          AND EXISTS (SELECT 1 FROM surface_placement_effective placement JOIN bindings binding
            ON binding.id = placement.binding_id
            WHERE placement.id = required.placement_id AND placement.registry_id = required.registry_id
              AND placement.state = 'ready' AND placement.completeness = 'complete'
              AND placement.desired_state = 'active'
              AND placement.resource_version = presence.observed_placement_resource_version
              AND placement.write_spec_version = presence.observed_write_spec_version
              AND binding.resource_version = presence.observed_binding_resource_version)
          AND EXISTS (SELECT 1 FROM registry_publication_object_evidence evidence
            WHERE evidence.publication_id = object.publication_id
              AND evidence.surface_object_id = object.surface_object_id
              AND evidence.placement_id = required.placement_id
              AND evidence.observed_hash = presence.observed_hash
              AND evidence.observed_size = presence.observed_size
              AND evidence.strong_etag = presence.etag)))";

impl Database {
    /// Loads a durable logical charge without consulting current placement state.
    ///
    /// # Errors
    /// Returns an error for corrupt accounting identity or a database failure.
    pub async fn surface_object_usage(
        &self,
        surface_object_id: i64,
    ) -> Result<Option<SurfaceObjectUsageRecord>> {
        self.backend
            .query_opt(
                "SELECT org_id, accounted_bytes, resource_version, updated_at
                   FROM surface_object_usage WHERE surface_object_id = ?1",
                &vals![surface_object_id],
            )
            .await?
            .map(|row| {
                let record = SurfaceObjectUsageRecord {
                    surface_object_id,
                    org_id: row.get(0)?,
                    accounted_bytes: row.get(1)?,
                    resource_version: row.get(2)?,
                    updated_at: row.get(3)?,
                };
                record.validate()?;
                Ok(record)
            })
            .transpose()
    }

    /// Builds an exact logical charge shared by verified registry publishers.
    ///
    /// The caller holds current organization, quota, usage, registry and catalogue
    /// row locks before these statements, and commits positive receipt/presence
    /// evidence in the same checked batch. A placement observation never supplies
    /// an earlier charge; only the explicit retained ledger does.
    ///
    /// # Errors
    /// Rejects invalid or changed charge ownership, integer overflow, inconsistent
    /// organization totals or a database failure.
    pub(crate) async fn verified_registry_object_usage_statements(
        &self,
        object_id: i64,
        org_id: Option<i64>,
        prior: Option<&SurfaceObjectUsageRecord>,
        size: i64,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        ensure!(
            object_id > 0 && org_id.is_none_or(|id| id > 0) && size >= 0 && now > 0,
            "verified registry logical charge is invalid"
        );
        if let Some(prior) = prior {
            prior.validate()?;
            prior
                .resource_version
                .checked_add(1)
                .context("registry charge revision exhausted")?;
            ensure!(
                prior.surface_object_id == object_id && prior.org_id == org_id,
                "verified registry logical charge changed ownership"
            );
        } else if self.surface_object(object_id).await?.is_some() {
            self.verified_registry_object_accounting_eligibility(object_id)
                .await?;
        }
        let delta_bytes = size
            .checked_sub(prior.map_or(0, |usage| usage.accounted_bytes))
            .context("registry accounting delta overflow")?;
        let delta_objects = i64::from(prior.is_none());
        let mut statements = vec![Self::verified_registry_object_accounting_fence(
            object_id, org_id,
        )];
        if let Some(org_id) = org_id {
            let minimum_bytes = prior
                .map_or(0, |charge| charge.accounted_bytes)
                .max(if delta_bytes < 0 { -delta_bytes } else { 0 });
            let minimum_objects = i64::from(prior.is_some());
            statements.push(CheckedStatement::exact(
                "UPDATE org_usage SET used_bytes = used_bytes + ?2,
                        object_count = object_count + ?3, updated_at = ?4
                  WHERE org_id = ?1 AND used_bytes >= ?5
                    AND used_bytes <= 9223372036854775807 - CASE WHEN ?2 > 0 THEN ?2 ELSE 0 END
                    AND object_count BETWEEN ?6 AND 9223372036854775807 - ?3
                    AND used_bytes = CAST(used_bytes AS BIGINT)
                    AND object_count = CAST(object_count AS BIGINT)
                    AND ((SELECT max_bytes FROM org_quotas WHERE org_id = ?1) IS NULL
                      OR used_bytes + ?2 <= (SELECT max_bytes FROM org_quotas WHERE org_id = ?1))
                    AND ((SELECT max_objects FROM org_quotas WHERE org_id = ?1) IS NULL
                      OR object_count + ?3 <= (SELECT max_objects FROM org_quotas WHERE org_id = ?1))",
                vals![
                    org_id,
                    delta_bytes,
                    delta_objects,
                    now,
                    minimum_bytes,
                    minimum_objects
                ],
                1,
            ));
        }
        statements.push(match prior {
            Some(prior) => CheckedStatement::exact(
                "UPDATE surface_object_usage SET accounted_bytes = ?2,
                        resource_version = resource_version + 1, updated_at = ?3
                  WHERE surface_object_id = ?1 AND accounted_bytes = ?4 AND resource_version = ?5
                    AND (org_id = CAST(?6 AS BIGINT) OR (org_id IS NULL AND CAST(?6 AS BIGINT) IS NULL))",
                vals![object_id, size, now, prior.accounted_bytes, prior.resource_version, org_id],
                1,
            ),
            None => CheckedStatement::exact(
                "INSERT INTO surface_object_usage
                   (surface_object_id, org_id, accounted_bytes, resource_version, updated_at)
                 SELECT object.id, ?2, ?3, 1, ?4 FROM surface_objects object
                  WHERE object.id = ?1 AND object.registry_id IS NOT NULL
                    AND object.cache_id IS NULL AND object.accounting_origin_version = 7
                    AND EXISTS (SELECT 1 FROM registries registry
                      WHERE registry.id = object.registry_id
                        AND (registry.org_id = CAST(?2 AS BIGINT)
                          OR (registry.org_id IS NULL AND CAST(?2 AS BIGINT) IS NULL)))",
                vals![object_id, org_id, size, now],
                1,
            ),
        });
        Ok(statements)
    }

    /// Retires logical object charges for a registry after empty-provider fences.
    pub(crate) async fn mirror_usage_retirement_statements(
        &self,
        registry_id: i64,
        org_id: Option<i64>,
        now: i64,
    ) -> Result<(Vec<CheckedStatement>, Vec<CheckedStatement>)> {
        let totals = self
            .backend
            .query_opt(
                "SELECT COUNT(*), CAST(COALESCE(SUM(charge.accounted_bytes), 0) AS BIGINT),
                        CAST(COALESCE(SUM(CASE WHEN charge.accounted_bytes >= 0 AND charge.resource_version > 0
                          AND (charge.org_id = CAST(?2 AS BIGINT)
                            OR (charge.org_id IS NULL AND CAST(?2 AS BIGINT) IS NULL))
                          THEN 0 ELSE 1 END), 0) AS BIGINT)
                   FROM surface_object_usage charge JOIN surface_objects object ON object.id = charge.surface_object_id
                  WHERE object.registry_id = ?1",
                &vals![registry_id, org_id],
            )
            .await?
            .context("registry charge census disappeared")?;
        let objects: i64 = totals.get(0)?;
        let bytes: i64 = totals.get(1)?;
        let corrupt: i64 = totals.get(2)?;
        ensure!(
            objects >= 0 && bytes >= 0 && corrupt == 0,
            "registry charges are inconsistent"
        );

        let mut locks = Vec::new();
        let mut settlement = Vec::new();
        if let Some(org_id) = org_id {
            let usage = self.org_usage(org_id).await?;
            let remaining_bytes = usage
                .used_bytes
                .checked_sub(bytes)
                .context("registry charge refund overflow")?;
            let remaining_objects = usage
                .object_count
                .checked_sub(objects)
                .context("registry count refund overflow")?;
            ensure!(
                remaining_bytes >= 0 && remaining_objects >= 0,
                "registry charge refund would underflow"
            );
            locks.extend([
                CheckedStatement::exact(
                    "UPDATE orgs SET updated_at = updated_at WHERE id = ?1",
                    vals![org_id],
                    1,
                ),
                CheckedStatement::exact(
                    "UPDATE org_usage SET updated_at = updated_at WHERE org_id = ?1",
                    vals![org_id],
                    1,
                ),
            ]);
            settlement.push(CheckedStatement::exact(
                "UPDATE org_usage SET used_bytes = ?2, object_count = ?3, updated_at = ?4
                  WHERE org_id = ?1 AND used_bytes = ?5 AND object_count = ?6",
                vals![
                    org_id,
                    remaining_bytes,
                    remaining_objects,
                    now,
                    usage.used_bytes,
                    usage.object_count
                ],
                1,
            ));
        }
        settlement.push(CheckedStatement::exact(
            "UPDATE surface_object_usage SET updated_at = updated_at WHERE surface_object_id IN
                (SELECT id FROM surface_objects WHERE registry_id = ?1)
              AND ?2 = (SELECT COUNT(*) FROM surface_object_usage charge
                JOIN surface_objects object ON object.id = charge.surface_object_id WHERE object.registry_id = ?1)
              AND ?3 = (SELECT CAST(COALESCE(SUM(charge.accounted_bytes), 0) AS BIGINT) FROM surface_object_usage charge
                JOIN surface_objects object ON object.id = charge.surface_object_id WHERE object.registry_id = ?1)",
            vals![registry_id, objects, bytes],
            u64::try_from(objects)?,
        ));
        settlement.push(CheckedStatement::exact(
            "DELETE FROM surface_object_usage WHERE surface_object_id IN
                (SELECT id FROM surface_objects WHERE registry_id = ?1)
              AND (org_id = CAST(?2 AS BIGINT) OR (org_id IS NULL AND CAST(?2 AS BIGINT) IS NULL))",
            vals![registry_id, org_id],
            u64::try_from(objects)?,
        ));
        Ok((locks, settlement))
    }
    /// Checks whether a registry object has a known logical accounting origin.
    ///
    /// This read grants no provider permission. Completion rechecks the origin,
    /// current owner and retained ledger under row locks in its checked batch.
    ///
    /// # Errors
    /// Refuses absent, inactive, non-registry or unknown legacy objects, changed
    /// charge ownership, malformed accounting records or database failure.
    pub async fn verified_registry_object_accounting_eligibility(
        &self,
        object_id: i64,
    ) -> Result<()> {
        let row = self.backend.query_opt(
            "SELECT registry.org_id, object.accounting_origin_version
               FROM surface_objects object JOIN registries registry ON registry.id = object.registry_id
              WHERE object.id = ?1 AND object.cache_id IS NULL AND object.lifecycle_state = 'active'",
            &vals![object_id],
        ).await?.context("verified registry accounting object is absent")?;
        let org_id: Option<i64> = row.get(0)?;
        let origin: Option<i64> = row.get(1)?;
        ensure!(
            origin.is_none_or(|version| version == 7),
            "registry accounting origin is invalid"
        );
        match self.surface_object_usage(object_id).await? {
            Some(charge) => ensure!(charge.org_id == org_id, "registry charge owner changed"),
            None => ensure!(
                origin == Some(7),
                "registry accounting origin is unknown; explicit reset or import is required"
            ),
        }
        Ok(())
    }

    /// Builds accounting and presence for an ordinary verified publication copy.
    ///
    /// The organization, quota, totals, registry, publication, catalogue and
    /// physical placement rows are locked before eligibility is rechecked. All
    /// charge and copy mutations execute together in the caller's checked batch.
    ///
    /// # Errors
    /// Refuses unknown accounting origins, changed object or placement identity,
    /// inconsistent ownership, invalid receipt fields or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn verified_registry_publication_presence_statements(
        &self,
        publication_id: &str,
        object_id: i64,
        placement_id: i64,
        hash: &str,
        size: i64,
        etag: Option<&str>,
        now: i64,
        fence: Option<(i64, i64)>,
    ) -> Result<Vec<CheckedStatement>> {
        self.verified_registry_object_accounting_eligibility(object_id)
            .await?;
        let row = self.backend.query_opt(
            "SELECT registry.id, registry.org_id, registry.resource_version,
                    object.resource_version, placement.binding_id,
                    placement.resource_version, binding.resource_version
               FROM surface_objects object JOIN registries registry ON registry.id = object.registry_id
               JOIN surface_placements placement ON placement.registry_id = registry.id
               JOIN bindings binding ON binding.id = placement.binding_id
              WHERE object.id = ?1 AND placement.id = ?2 AND object.lifecycle_state = 'active'",
            &vals![object_id, placement_id],
        ).await?.context("verified publication target disappeared")?;
        let registry_id: i64 = row.get(0)?;
        let org_id: Option<i64> = row.get(1)?;
        let registry_version: i64 = row.get(2)?;
        let object_version: i64 = row.get(3)?;
        let binding_id: i64 = row.get(4)?;
        let placement_version: i64 = row.get(5)?;
        let binding_version: i64 = row.get(6)?;
        ensure!(
            fence.is_none_or(|pins| pins == (placement_version, binding_version)),
            "verified publication placement changed"
        );
        let charge = self.surface_object_usage(object_id).await?;

        let mut statements = Self::verified_registry_accounting_owner_locks(org_id);
        statements.extend([
            CheckedStatement::exact(
                "UPDATE registries SET updated_at = updated_at WHERE id = ?1 AND resource_version = ?2",
                vals![registry_id, registry_version], 1,
            ),
            CheckedStatement::exact(
                "UPDATE registry_publication_state SET resource_version = resource_version WHERE registry_id = ?1",
                vals![registry_id], 1,
            ),
            CheckedStatement::exact(
                "UPDATE registry_publications SET mutation_version = mutation_version
                  WHERE publication_id = ?1 AND registry_id = ?2 AND state IN ('preparing', 'writing_pointers')",
                vals![publication_id, registry_id], 1,
            ),
            CheckedStatement::exact(
                "UPDATE surface_objects SET updated_at = updated_at
                  WHERE id = ?1 AND registry_id = ?2 AND resource_version = ?3 AND lifecycle_state = 'active'",
                vals![object_id, registry_id, object_version], 1,
            ),
            CheckedStatement::exact(
                "UPDATE bindings SET updated_at = updated_at WHERE id = ?1 AND resource_version = ?2",
                vals![binding_id, binding_version], 1,
            ),
            CheckedStatement::exact(
                "UPDATE surface_placements SET updated_at = updated_at
                  WHERE id = ?1 AND registry_id = ?2 AND resource_version = ?3 AND binding_id = ?4",
                vals![placement_id, registry_id, placement_version, binding_id], 1,
            ),
            CheckedStatement::exact(
                "UPDATE registry_publication_objects SET expected_size = expected_size
                  WHERE publication_id = ?1 AND surface_object_id = ?2 AND registry_id = ?3
                    AND expected_hash = ?4 AND expected_size = ?5",
                vals![publication_id, object_id, registry_id, hash, size], 1,
            ),
        ]);
        statements.extend(
            self.verified_registry_object_usage_statements(
                object_id,
                org_id,
                charge.as_ref(),
                size,
                now,
            )
            .await?,
        );
        statements.extend(Self::registry_publication_object_presence_statements(
            publication_id,
            object_id,
            placement_id,
            hash,
            size,
            etag,
            now,
            Some((placement_version, binding_version)),
        )?);
        Ok(statements)
    }

    pub(crate) fn verified_registry_accounting_owner_locks(
        org_id: Option<i64>,
    ) -> Vec<CheckedStatement> {
        let Some(org_id) = org_id else {
            return Vec::new();
        };
        vec![
            CheckedStatement::exact(
                "UPDATE orgs SET updated_at = updated_at WHERE id = ?1",
                vals![org_id],
                1,
            ),
            // Materializing an unlimited cap row makes a concurrent first cap
            // insertion serialize with verification instead of racing absence.
            CheckedStatement::unchecked(
                "INSERT INTO org_quotas(org_id) VALUES (?1) ON CONFLICT(org_id) DO NOTHING",
                vals![org_id],
            ),
            CheckedStatement::exact(
                "UPDATE org_quotas SET max_bytes = max_bytes WHERE org_id = ?1",
                vals![org_id],
                1,
            ),
            CheckedStatement::exact(
                "UPDATE org_usage SET updated_at = updated_at WHERE org_id = ?1",
                vals![org_id],
                1,
            ),
        ]
    }

    pub(crate) fn verified_registry_object_accounting_fence(
        object_id: i64,
        org_id: Option<i64>,
    ) -> CheckedStatement {
        CheckedStatement::exact(
            "UPDATE surface_objects SET updated_at = updated_at
              WHERE id = ?1 AND cache_id IS NULL AND lifecycle_state = 'active'
                AND EXISTS (SELECT 1 FROM registries registry WHERE registry.id = surface_objects.registry_id
                  AND (registry.org_id = CAST(?2 AS BIGINT)
                    OR (registry.org_id IS NULL AND CAST(?2 AS BIGINT) IS NULL)))
                AND (accounting_origin_version = 7 OR EXISTS
                  (SELECT 1 FROM surface_object_usage charge WHERE charge.surface_object_id = surface_objects.id
                    AND (charge.org_id = CAST(?2 AS BIGINT)
                      OR (charge.org_id IS NULL AND CAST(?2 AS BIGINT) IS NULL))))",
            vals![object_id, org_id], 1,
        )
    }
}
