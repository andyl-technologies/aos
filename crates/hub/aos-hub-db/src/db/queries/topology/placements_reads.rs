//! Placements reads in the topology capability.

use super::*;

impl Database {
    /// Lists placements belonging to one surface in selection order.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_surface_placements(
        &self,
        surface: SurfaceTarget,
    ) -> Result<Vec<SurfacePlacementRecord>> {
        let (registry_id, cache_id) = surface.ids();
        let rows = self
            .backend
            .query(
                &format!(
                    "SELECT {PLACEMENT_COLUMNS} FROM surface_placement_effective
             WHERE registry_id = ?1 OR cache_id = ?2
             ORDER BY read_order, name"
                ),
                &vals![registry_id, cache_id],
            )
            .await?;
        rows.iter().map(row_to_surface_placement).collect()
    }

    /// Lists placements that may safely serve one read in deterministic order.
    ///
    /// Every returned placement is read-enabled, ready or degraded, complete,
    /// and non-archive. Registry pointer reads additionally require the
    /// placement watermark to equal the registry's authoritative current
    /// publication. Mutable and immutable reads both require exact `present`
    /// hash-and-size evidence. Missing, incomplete, or tombstoned inventory
    /// fails closed. The returned plan distinguishes an unknown object from a
    /// miss that contradicts authoritative current object inventory.
    ///
    /// Results are ordered by `read_order`, placement name, then database id.
    ///
    /// # Errors
    ///
    /// Returns an error when a current-publication read targets a cache, an
    /// object key is invalid, or the database query fails.
    pub async fn readable_surface_placements(
        &self,
        surface: SurfaceTarget,
        requirement: PlacementReadRequirement<'_>,
    ) -> Result<PlacementReadPlan> {
        self.readable_surface_placements_with_kinds(surface, requirement, false)
            .await
    }

    /// Lists placements that may safely serve one route-scoped read.
    ///
    /// When `selection` is absent or names neither a pinned placement nor a
    /// placement-policy revision, this preserves the default `(read_order,
    /// name, id)` complete non-archive fallback of
    /// [`Self::readable_surface_placements`].
    ///
    /// When `selection` pins one placement, only that eligible complete
    /// placement is returned. When it names a published placement-policy
    /// revision, this evaluates `ordered_failover`, `local_then_remote`, or
    /// `hash_partition` (including shard placements whose hash bucket matches
    /// the object's partition key for immutable reads, plus `complete_fallback`
    /// groups) while enforcing the exact same presence, completeness, and
    /// publication-watermark consistency rules.
    ///
    /// # Errors
    ///
    /// Returns an error when both a pinned placement and a policy revision are
    /// supplied, when the named policy revision is missing, unpublished, or
    /// belongs to another surface, or on database failure.
    pub async fn readable_surface_placements_for_route(
        &self,
        surface: SurfaceTarget,
        requirement: PlacementReadRequirement<'_>,
        object_key: Option<&str>,
        selection: Option<&RoutePlacementSelection>,
    ) -> Result<PlacementReadPlan> {
        let Some(selection) = selection else {
            return self.readable_surface_placements(surface, requirement).await;
        };
        if selection.placement_id.is_none() && selection.placement_policy_revision_id.is_none() {
            return self.readable_surface_placements(surface, requirement).await;
        }
        if selection.placement_id.is_some() && selection.placement_policy_revision_id.is_some() {
            bail!("route cannot specify both a pinned placement and a placement policy");
        }

        if let Some(pinned_id) = selection.placement_id {
            let mut plan = self
                .readable_surface_placements_with_kinds(surface, requirement, false)
                .await?;
            plan.candidates
                .retain(|placement| placement.id == pinned_id);
            return Ok(plan);
        }

        let Some(revision_id) = selection.placement_policy_revision_id.as_deref() else {
            return self.readable_surface_placements(surface, requirement).await;
        };
        let revision = self
            .placement_policy_revision(revision_id)
            .await?
            .context("route placement policy revision does not exist")?;
        if revision.state != "published" {
            bail!("route placement policy revision is not published");
        }
        if revision.surface != surface {
            bail!("route placement policy revision belongs to another surface");
        }
        let (groups, members) = self.placement_policy_revision_shape(revision_id).await?;

        // Mutable registry pointers are never served from shard placements.
        let allow_shards = revision.spec.kind == "hash_partition"
            && !matches!(
                requirement,
                PlacementReadRequirement::RegistryCurrentPublication(_)
            );
        let base_plan = self
            .readable_surface_placements_with_kinds(surface, requirement, allow_shards)
            .await?;

        let eligible_by_id: std::collections::HashMap<i64, SurfacePlacementRecord> = base_plan
            .candidates
            .into_iter()
            .map(|placement| (placement.id, placement))
            .collect();

        let mut selected = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut push_group = |group_id: &str, bucket: Option<i64>, permit_shards: bool| {
            for member in members.iter().filter(|member| member.group_id == group_id) {
                if member.placement_kind == "shard" {
                    if !permit_shards {
                        continue;
                    }
                    let Some(bucket) = bucket else {
                        continue;
                    };
                    let (Some(start), Some(end)) = (member.range_start, member.range_end) else {
                        continue;
                    };
                    if !(start <= bucket && bucket < end) {
                        continue;
                    }
                }
                if let Some(placement) = eligible_by_id.get(&member.placement_id)
                    && seen.insert(placement.id)
                {
                    selected.push(placement.clone());
                }
            }
        };

        match revision.spec.kind.as_str() {
            "ordered_failover" => {
                for group in groups.iter().filter(|group| group.purpose == "ordered") {
                    push_group(&group.group_id, None, false);
                }
            }
            "local_then_remote" => {
                let is_local = match (
                    selection.verified_local_boundary.as_ref(),
                    revision.spec.local_boundary_id.as_deref(),
                    revision.spec.local_boundary_revision,
                ) {
                    (
                        Some((request_boundary, request_rev)),
                        Some(policy_boundary),
                        Some(policy_rev),
                    ) if request_boundary == policy_boundary && *request_rev == policy_rev => {
                        self.boundary_revision_is_active_and_verified(policy_boundary, policy_rev)
                            .await?
                    }
                    _ => false,
                };
                if is_local {
                    for group in groups.iter().filter(|group| group.purpose == "local") {
                        push_group(&group.group_id, None, false);
                    }
                    if revision.spec.allow_remote_fallback == Some(true) {
                        for group in groups.iter().filter(|group| group.purpose == "remote") {
                            push_group(&group.group_id, None, false);
                        }
                    }
                } else {
                    for group in groups.iter().filter(|group| group.purpose == "remote") {
                        push_group(&group.group_id, None, false);
                    }
                }
            }
            "hash_partition" => {
                let effective_key = match requirement {
                    PlacementReadRequirement::ImmutableObject(key)
                    | PlacementReadRequirement::RegistryCurrentPublication(key) => Some(key),
                    PlacementReadRequirement::Untracked => object_key,
                };
                if allow_shards
                    && let Some(key) = effective_key
                    && let Some(partition_key) =
                        self.surface_object_partition_key(surface, key).await?
                {
                    let (_, bucket) = aos_hub_model::delivery::hash_range_v1(&partition_key);
                    let hash_groups: Vec<(&str, aos_hub_model::delivery::HashRange)> = groups
                        .iter()
                        .filter(|group| group.purpose == "hash_range")
                        .filter_map(|group| {
                            let start = u32::try_from(group.range_start?).ok()?;
                            let end = u32::try_from(group.range_end?).ok()?;
                            let range = aos_hub_model::delivery::HashRange { start, end };
                            range.is_valid().then_some((group.group_id.as_str(), range))
                        })
                        .collect();
                    let ranges: Vec<_> = hash_groups.iter().map(|(_, range)| *range).collect();
                    if let Some(selected_range) =
                        aos_hub_model::delivery::select_hash_range(&ranges, bucket)
                        && let Some((group_id, _)) = hash_groups
                            .iter()
                            .find(|(_, range)| *range == selected_range)
                    {
                        push_group(group_id, Some(i64::from(bucket)), true);
                    }
                }
                for group in groups
                    .iter()
                    .filter(|group| group.purpose == "complete_fallback")
                {
                    push_group(&group.group_id, None, false);
                }
            }
            other => bail!("unsupported placement policy kind '{other}'"),
        }

        Ok(PlacementReadPlan {
            has_configured_placements: base_plan.has_configured_placements,
            has_policy_only_shards: false,
            candidates: selected,
            miss_is_inconsistent: base_plan.miss_is_inconsistent,
        })
    }

    async fn boundary_revision_is_active_and_verified(
        &self,
        boundary_id: &str,
        revision: i64,
    ) -> Result<bool> {
        Ok(self
            .backend
            .query_opt(
                "SELECT 1
                 FROM network_policy_revisions r
                 JOIN network_policy_revision_lifecycle l
                   ON l.boundary_id = r.boundary_id AND l.revision = r.revision
                 JOIN network_policy_observations o
                   ON o.boundary_id = r.boundary_id AND o.revision = r.revision
                 WHERE r.boundary_id = ?1 AND r.revision = ?2
                   AND l.state = 'active'
                   AND o.state = 'verified'
                   AND o.protected_transport_observed = r.protected_transport_required
                   AND o.trusted_ingress_observed = r.trusted_ingress_kind",
                &vals![boundary_id, revision],
            )
            .await?
            .is_some())
    }

    async fn surface_object_partition_key(
        &self,
        surface: SurfaceTarget,
        object_key: &str,
    ) -> Result<Option<[u8; 32]>> {
        let (registry_id, cache_id) = surface.ids();
        let row = self
            .backend
            .query_opt(
                "SELECT partition_key FROM surface_objects
                 WHERE (registry_id = ?1 OR cache_id = ?2)
                   AND object_key = ?3
                   AND lifecycle_state = 'active'",
                &vals![registry_id, cache_id, object_key],
            )
            .await?;
        if let Some(row) = row
            && let Some(bytes) = row.get::<Option<Vec<u8>>>(0)?
            && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Ok(Some(key));
        }
        Ok(None)
    }

    async fn readable_surface_placements_with_kinds(
        &self,
        surface: SurfaceTarget,
        requirement: PlacementReadRequirement<'_>,
        allow_shards: bool,
    ) -> Result<PlacementReadPlan> {
        let (registry_id, cache_id) = surface.ids();
        let kind_clause = if allow_shards {
            "p.kind IN ('complete', 'shard')"
        } else {
            "p.kind = 'complete'"
        };
        let eligibility = format!(
            "p.effective_read_enabled = 1
            AND p.state IN ('ready', 'degraded')
            AND {kind_clause}
            AND p.completeness = 'complete'
            AND p.derived_role <> 'archive'"
        );
        let (sql, values) = match requirement {
            PlacementReadRequirement::RegistryCurrentPublication(object_key) => {
                let Some(registry_id) = registry_id else {
                    bail!("current-publication placement reads require a registry");
                };
                validate_key_bytes(object_key, "surface object key", 512)?;
                (
                    format!(
                        "SELECT {PLACEMENT_COLUMNS},
                           CASE WHEN {eligibility}
                             AND p.mutable_publication_id IS NOT NULL
                             AND p.mutable_publication_id = (
                               SELECT ps.current_publication_id
                               FROM registry_publication_state ps
                               WHERE ps.registry_id = ?1)
                             AND EXISTS (SELECT 1 FROM surface_objects o
                               JOIN registry_publication_state ps
                                 ON ps.registry_id = o.registry_id
                               JOIN object_placements op
                                 ON op.surface_object_id = o.id
                                AND op.placement_id = p.id
                               WHERE o.registry_id = ?1 AND o.object_key = ?2
                                 AND o.object_kind = 'mutable_pointer'
                                 AND o.lifecycle_state = 'active'
                                 AND o.mutable_publication_id = ps.current_publication_id
                                 AND o.content_hash IS NOT NULL AND o.size IS NOT NULL
                                 AND op.state = 'present'
                                 AND op.observed_hash = o.content_hash
                                 AND op.observed_size = o.size)
                           THEN 1 ELSE 0 END,
                           CASE WHEN EXISTS (SELECT 1 FROM surface_objects o
                             JOIN registry_publication_state ps
                               ON ps.registry_id = o.registry_id
                             WHERE o.registry_id = ?1 AND o.object_key = ?2
                               AND o.object_kind = 'mutable_pointer'
                               AND o.lifecycle_state = 'active'
                               AND o.mutable_publication_id = ps.current_publication_id)
                           THEN 1 ELSE 0 END
                         FROM surface_placement_effective p
                         WHERE p.registry_id = ?1
                         ORDER BY p.read_order, p.name, p.id"
                    ),
                    vals![registry_id, object_key],
                )
            }
            PlacementReadRequirement::ImmutableObject(object_key) => {
                validate_key_bytes(object_key, "surface object key", 512)?;
                (
                    format!(
                        "SELECT {PLACEMENT_COLUMNS},
                           CASE WHEN {eligibility} AND EXISTS (SELECT 1 FROM surface_objects o
                                 JOIN object_placements op
                                   ON op.surface_object_id = o.id
                                  AND op.placement_id = p.id
                                 WHERE (o.registry_id = ?1 OR o.cache_id = ?2)
                                   AND o.object_key = ?3
                                   AND o.object_kind = 'immutable'
                                   AND o.lifecycle_state = 'active'
                                   AND o.content_hash IS NOT NULL
                                   AND o.size IS NOT NULL
                                   AND op.state = 'present'
                                   AND op.observed_hash = o.content_hash
                                   AND op.observed_size = o.size)
                           THEN 1 ELSE 0 END,
                           CASE WHEN EXISTS (SELECT 1 FROM surface_objects o
                             WHERE (o.registry_id = ?1 OR o.cache_id = ?2)
                               AND o.object_key = ?3
                               AND o.object_kind = 'immutable'
                               AND o.lifecycle_state = 'active')
                           THEN 1 ELSE 0 END
                         FROM surface_placement_effective p
                         WHERE (p.registry_id = ?1 OR p.cache_id = ?2)
                         ORDER BY p.read_order, p.name, p.id"
                    ),
                    vals![registry_id, cache_id, object_key],
                )
            }
            PlacementReadRequirement::Untracked => (
                format!(
                    "SELECT {PLACEMENT_COLUMNS},
                       CASE WHEN {eligibility} THEN 1 ELSE 0 END,
                       0
                     FROM surface_placement_effective p
                     WHERE (p.registry_id = ?1 OR p.cache_id = ?2)
                     ORDER BY p.read_order, p.name, p.id"
                ),
                vals![registry_id, cache_id],
            ),
        };
        let rows = self.backend.query(&sql, &values).await?;
        let candidates = rows
            .iter()
            .filter_map(|row| match row.get::<bool>(PLACEMENT_COLUMN_COUNT) {
                Ok(true) => Some(row_to_surface_placement(row)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<Vec<_>>>()?;
        let miss_is_inconsistent = rows
            .first()
            .map(|row| row.get::<bool>(PLACEMENT_COLUMN_COUNT + 1))
            .transpose()?
            .unwrap_or(false);
        let has_policy_only_shards = rows
            .iter()
            .map(row_to_surface_placement)
            .collect::<Result<Vec<_>>>()?
            .iter()
            .any(|placement| placement.kind == "shard");
        Ok(PlacementReadPlan {
            has_configured_placements: !rows.is_empty(),
            has_policy_only_shards,
            candidates,
            miss_is_inconsistent,
        })
    }

    /// Lists confirmed placement equivalences for one surface.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_placement_equivalences(
        &self,
        surface: SurfaceTarget,
    ) -> Result<Vec<PlacementEquivalenceRecord>> {
        let (registry_id, cache_id) = surface.ids();
        self.backend
            .query(
                "SELECT equivalence.id, a.name, b.name, equivalence.evidence_digest,
                        equivalence.state, equivalence.creation_token,
                        equivalence.confirmed_at, equivalence.resource_version
                 FROM placement_equivalences equivalence
                 JOIN surface_placements a ON a.id = equivalence.placement_a_id
                 JOIN surface_placements b ON b.id = equivalence.placement_b_id
                 WHERE a.registry_id = ?1 OR a.cache_id = ?2
                 ORDER BY equivalence.id",
                &vals![registry_id, cache_id],
            )
            .await?
            .iter()
            .map(|row| {
                Ok(PlacementEquivalenceRecord {
                    id: row.get(0)?,
                    surface,
                    placement_a: row.get(1)?,
                    placement_b: row.get(2)?,
                    evidence_digest: row.get(3)?,
                    state: row.get(4)?,
                    creation_token: row.get(5)?,
                    confirmed_at: row.get(6)?,
                    resource_version: row.get(7)?,
                })
            })
            .collect()
    }
}
