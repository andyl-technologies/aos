//! Channels helpers in the releases capability.

use aos_release_format::version::{LegacyChannelFloor, ReleaseId};

use super::*;

/// Strips the canonical `release-` or `aos-` bundle prefix to match the bare
/// Git release tag stored in `releases.semver`.
#[must_use]
pub(in crate::db) fn normalize_release_semver(value: &str) -> &str {
    value
        .strip_prefix("release-")
        .or_else(|| value.strip_prefix("aos-"))
        .unwrap_or(value)
}

/// Parses a release frontier for monotonic channel-floor comparisons.
///
/// Prefers canonical [`ReleaseId::parse_monotonic`] (`release-<ReleaseVersion>`
/// or `<ReleaseVersion>`). Falls back to [`LegacyChannelFloor::parse`] for
/// third-party SemVer registries and zero-padded CalVer fixtures, while
/// rejecting retired `aos-*` prefixes on new channel advances.
///
/// # Errors
///
/// Returns an error if `value` is malformed, uses a retired `aos-*` prefix, or
/// cannot be parsed as a valid version.
pub(in crate::db) fn parse_monotonic_release_version(value: &str) -> Result<semver::Version> {
    if let Ok(version) = ReleaseId::parse_monotonic(value) {
        return Ok(version);
    }
    let floor = LegacyChannelFloor::parse(value)
        .with_context(|| format!("invalid release version '{value}'"))?;
    anyhow::ensure!(
        !floor.is_aos_prefix(),
        "legacy 'aos-' release identifier '{value}' cannot advance a channel frontier; use canonical 'release-<version>'"
    );
    Ok(floor.into_semver())
}

/// Parses an existing recorded channel floor from `channel_floors`.
///
/// Reads both canonical identifiers and historical pre-migration rows
/// (`aos-*`, zero-padded CalVer, bare SemVer) via [`LegacyChannelFloor`] so
/// existing database rows remain monotonically comparable without migration.
fn parse_recorded_channel_floor(value: &str) -> Result<semver::Version> {
    LegacyChannelFloor::parse(value)
        .map(LegacyChannelFloor::into_semver)
        .with_context(|| format!("invalid recorded channel floor '{value}'"))
}

impl Database {
    // -- anti-rollback floors ------------------------------------------------

    pub(in crate::db) async fn channel_floor_advance_statements(
        &self,
        registry_id: i64,
        channel_name: &str,
        frontier: &str,
    ) -> Result<Vec<CheckedStatement>> {
        let frontier_version = parse_monotonic_release_version(frontier)
            .with_context(|| format!("channel '{channel_name}' has invalid frontier"))?;
        let mut statements = Vec::new();
        let floor = self.channel_floor(registry_id, channel_name).await?;
        if let Some(floor) = floor {
            let floor_version = parse_recorded_channel_floor(&floor).with_context(|| {
                format!("channel '{channel_name}' has an invalid recorded floor")
            })?;
            anyhow::ensure!(
                frontier_version >= floor_version,
                "channel '{channel_name}' frontier {frontier} is below the recorded floor {floor}: refusing rollback"
            );
            statements.push(CheckedStatement::exact(
                "DELETE FROM channel_floors
                 WHERE registry_id = ?1 AND channel = ?2 AND floor = ?3",
                vals![registry_id, channel_name, floor].to_vec(),
                1,
            ));
        }
        statements.push(CheckedStatement::exact(
            "INSERT INTO channel_floors (registry_id, channel, floor)
             VALUES (?1, ?2, ?3)",
            vals![registry_id, channel_name, frontier].to_vec(),
            1,
        ));
        Ok(statements)
    }

    /// Builds channel-rewrite statements for full and incremental index passes
    /// while preserving ledger-advanced channels.
    ///
    /// Channels recorded in `release_channel_advances` or
    /// `release_direct_channel_advances` are never deactivated when omitted
    /// from an indexer snapshot, are never overwritten by a snapshot entry
    /// carrying a null frontier, and self-heal back to `active = 1` when they
    /// retain a non-null frontier after a prior deactivation.
    ///
    /// # Errors
    ///
    /// Returns an error if querying existing channel state or chunking
    /// partition inserts fails.
    pub(in crate::db) async fn channel_snapshot_statements(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
    ) -> Result<Vec<Statement>> {
        let mut stmts = Vec::new();
        // Preserve ledger-advanced channels recorded in
        // `release_channel_advances` or `release_direct_channel_advances`
        // so an indexer snapshot that omits them or carries a null frontier
        // cannot deactivate or rewind an authorized channel advance.
        stmts.push(Statement::new(
            "UPDATE channels SET active = 0
             WHERE registry_id = ?1
               AND NOT EXISTS (
                 SELECT 1 FROM release_channel_advances advance
                 WHERE advance.registry_id = channels.registry_id
                   AND advance.channel = channels.name
               )
               AND NOT EXISTS (
                 SELECT 1 FROM release_direct_channel_advances direct_advance
                 WHERE direct_advance.registry_id = channels.registry_id
                   AND direct_advance.channel = channels.name
               )",
            vals![registry_id].to_vec(),
        ));
        // Self-heal any ledger-advanced channel that a prior index pass
        // deactivated while retaining its non-null frontier and partitions.
        stmts.push(Statement::new(
            "UPDATE channels SET active = 1
             WHERE registry_id = ?1
               AND active = 0
               AND frontier IS NOT NULL
               AND (
                 EXISTS (
                   SELECT 1 FROM release_channel_advances advance
                   WHERE advance.registry_id = channels.registry_id
                     AND advance.channel = channels.name
                 )
                 OR EXISTS (
                   SELECT 1 FROM release_direct_channel_advances direct_advance
                   WHERE direct_advance.registry_id = channels.registry_id
                     AND direct_advance.channel = channels.name
                 )
               )",
            vals![registry_id].to_vec(),
        ));
        if channels.is_empty() {
            return Ok(stmts);
        }
        // Client-side channel ids (assigned in order) so the caller executes
        // one batch with no mid-flight `last_insert_rowid`; the per-registry
        // sequential indexer rules out concurrent writers colliding on the id base.
        let mut next_channel = self.max_id("channels").await?;
        let existing_channels: std::collections::BTreeMap<String, i64> = self
            .backend
            .query(
                "SELECT name, id FROM channels WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await?
            .into_iter()
            .map(|row| Ok((row.get::<String>(0)?, row.get::<i64>(1)?)))
            .collect::<Result<_>>()?;
        let advanced_channels: std::collections::BTreeSet<String> =
            if channels.iter().any(|c| c.frontier.is_none()) {
                self.backend
                    .query(
                        "SELECT DISTINCT channel FROM release_channel_advances
                         WHERE registry_id = ?1
                         UNION
                         SELECT DISTINCT channel FROM release_direct_channel_advances
                         WHERE registry_id = ?1",
                        &vals![registry_id],
                    )
                    .await?
                    .into_iter()
                    .map(|row| row.get::<String>(0))
                    .collect::<Result<_>>()?
            } else {
                std::collections::BTreeSet::new()
            };
        for channel in channels {
            if channel.frontier.is_none() && advanced_channels.contains(&channel.name) {
                continue;
            }
            let channel_id = if let Some(&id) = existing_channels.get(&channel.name) {
                id
            } else {
                next_channel += 1;
                next_channel
            };
            stmts.push(Statement::new(
                "INSERT INTO channels (id, registry_id, name, frontier, active)
                 VALUES (?1, ?2, ?3, ?4, 1)
                 ON CONFLICT(registry_id, name) DO UPDATE SET
                   frontier = excluded.frontier, active = 1",
                vals![channel_id, registry_id, channel.name, channel.frontier].to_vec(),
            ));
            let mut partition_rows = Vec::with_capacity(channel.partitions.len());
            let mut present_buckets = Vec::with_capacity(channel.partitions.len());
            let mut absent_buckets = Vec::new();
            for (bucket, release) in channel.partitions.iter().enumerate() {
                let bucket_i64 =
                    i64::try_from(bucket).context("channel partition bucket overflow")?;
                if let Some(release) = release.as_ref() {
                    present_buckets.push(bucket_i64);
                    partition_rows.push(vals![channel_id, bucket_i64, release]);
                } else {
                    absent_buckets.push(bucket_i64);
                }
            }
            if partition_rows.is_empty() {
                stmts.push(Statement::new(
                    "DELETE FROM channel_partitions WHERE channel_id = ?1",
                    vals![channel_id].to_vec(),
                ));
            } else {
                // Upsert present buckets in bounded multi-row batches instead of
                // wiping and reinserting all 256 rows on every index pass.
                extend_multirow_insert_owned(
                    &mut stmts,
                    "INSERT INTO channel_partitions (channel_id, bucket, release)",
                    partition_rows,
                    " ON CONFLICT(channel_id, bucket) DO UPDATE SET release = excluded.release",
                )?;
                if present_buckets.len() <= SNAPSHOT_MAX_BOUND_PARAMETERS - 1 {
                    let placeholders = (0..present_buckets.len())
                        .map(|index| format!("?{}", index + 2))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let mut params = Vec::with_capacity(present_buckets.len() + 1);
                    params.push(Value::Int(channel_id));
                    params.extend(present_buckets.into_iter().map(Value::Int));
                    stmts.push(Statement::new(
                        format!(
                            "DELETE FROM channel_partitions
                             WHERE channel_id = ?1 AND bucket NOT IN ({placeholders})"
                        ),
                        params,
                    ));
                } else {
                    // More than 95 buckets are present (typically all 256).
                    // Delete only explicitly absent buckets plus any out-of-range
                    // rows while staying within the portable parameter bound.
                    for chunk in absent_buckets.chunks(SNAPSHOT_MAX_BOUND_PARAMETERS - 1) {
                        let placeholders = (0..chunk.len())
                            .map(|index| format!("?{}", index + 2))
                            .collect::<Vec<_>>()
                            .join(", ");
                        let mut params = Vec::with_capacity(chunk.len() + 1);
                        params.push(Value::Int(channel_id));
                        params.extend(chunk.iter().copied().map(Value::Int));
                        stmts.push(Statement::new(
                            format!(
                                "DELETE FROM channel_partitions
                                 WHERE channel_id = ?1 AND bucket IN ({placeholders})"
                            ),
                            params,
                        ));
                    }
                    let max_bucket = i64::try_from(channel.partitions.len())
                        .context("channel partition count overflow")?;
                    stmts.push(Statement::new(
                        "DELETE FROM channel_partitions
                         WHERE channel_id = ?1 AND (bucket < 0 OR bucket >= ?2)",
                        vals![channel_id, max_bucket].to_vec(),
                    ));
                }
            }
        }
        Ok(stmts)
    }

    pub(in crate::db) async fn channel_floor_guard_statements(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
    ) -> Result<Vec<CheckedStatement>> {
        let mut statements = Vec::new();
        let mut names = std::collections::BTreeSet::new();
        for channel in channels {
            anyhow::ensure!(
                names.insert(channel.name.as_str()),
                "snapshot repeats channel '{}'",
                channel.name
            );
            let Some(frontier) = channel.frontier.as_deref() else {
                continue;
            };
            statements.extend(
                self.channel_floor_advance_statements(registry_id, &channel.name, frontier)
                    .await?,
            );
        }
        Ok(statements)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::{Database, parse_monotonic_release_version};

    #[test]
    fn parse_monotonic_release_version_accepts_canonical_release_prefix() {
        let dev = parse_monotonic_release_version("release-2026.12.0-dev.20261217.1")
            .expect("canonical prerelease ID");
        assert_eq!(dev.major, 2026);
        assert_eq!(dev.minor, 12);
        assert_eq!(dev.patch, 0);
        assert_eq!(dev.pre.as_str(), "dev.20261217.1");

        let calver = parse_monotonic_release_version("release-2026.03.0")
            .expect("legacy CalVer ID with zero-padded month");
        assert_eq!(calver, semver::Version::new(2026, 3, 0));
    }

    #[test]
    fn parse_monotonic_release_version_preserves_ordering_across_prefix_forms() {
        let prefixed_calver = parse_monotonic_release_version("release-2026.03.0").expect("v1");
        let bare_calver = parse_monotonic_release_version("2026.03.0").expect("v1 bare");
        assert_eq!(prefixed_calver, bare_calver);

        let dev_1 =
            parse_monotonic_release_version("release-2026.12.0-dev.20261217.1").expect("dev 1");
        let dev_2 = parse_monotonic_release_version("2026.12.0-dev.20261217.2").expect("dev 2");
        let final_rel = parse_monotonic_release_version("release-2026.12.0").expect("final");
        let bare_next = parse_monotonic_release_version("2026.12.1").expect("next patch");

        assert!(prefixed_calver < dev_1);
        assert!(dev_1 < dev_2);
        assert!(dev_2 < final_rel);
        assert!(final_rel < bare_next);
    }

    #[test]
    fn parse_monotonic_release_version_rejects_invalid_and_aos_prefixed_values() {
        for invalid in [
            "",
            "release-",
            "release-notaversion",
            "release-release-2026.03.0",
            "release-2026.03",
            "release-2026.03.0.1",
            "v2026.12.0",
            "aos-2026.9.0-rc.1",
        ] {
            assert!(
                parse_monotonic_release_version(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn channel_floor_advance_accepts_canonical_release_ids_and_blocks_rollback() {
        let db = Database::open_in_memory().await.expect("in-memory db");
        let registry_id = db
            .register_registry("canonical-floor", &[], false)
            .await
            .expect("register registry");

        let first = db
            .channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.1",
            )
            .await
            .expect("first canonical floor advance");
        db.backend
            .checked_batch(&first)
            .await
            .expect("apply first floor");

        let second = db
            .channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.2",
            )
            .await
            .expect("forward canonical floor advance");
        db.backend
            .checked_batch(&second)
            .await
            .expect("apply second floor");

        assert!(
            db.channel_floor_advance_statements(
                registry_id,
                "dev",
                "release-2026.12.0-dev.20261217.1",
            )
            .await
            .is_err(),
            "rollback to older canonical release ID must fail"
        );
    }

    #[tokio::test]
    async fn channel_floor_reads_legacy_aos_and_bare_floors_and_blocks_rollback() {
        let db = Database::open_in_memory().await.expect("in-memory db");
        let registry_id = db
            .register_registry("legacy-floor", &[], false)
            .await
            .expect("register registry");

        // Seed a historical DB row written before canonical release-<version>.
        db.set_channel_floor(registry_id, "candidate", "aos-2026.9.0-rc.1")
            .await
            .expect("seed legacy aos floor");

        // Rolling back below the historical aos- floor must fail closed.
        assert!(
            db.channel_floor_advance_statements(registry_id, "candidate", "release-2026.8.0")
                .await
                .is_err(),
            "rollback below legacy aos-* floor must be rejected"
        );

        // Advancing with a new aos-* frontier is refused.
        assert!(
            db.channel_floor_advance_statements(registry_id, "candidate", "aos-2026.9.0-rc.2")
                .await
                .is_err(),
            "new aos-* frontier must be rejected"
        );

        // Advancing to canonical release-2026.9.0-rc.2 succeeds and upgrades the floor.
        let upgrade = db
            .channel_floor_advance_statements(registry_id, "candidate", "release-2026.9.0-rc.2")
            .await
            .expect("advance from legacy aos-* floor to canonical release id");
        db.backend
            .checked_batch(&upgrade)
            .await
            .expect("apply upgraded floor");

        assert_eq!(
            db.channel_floor(registry_id, "candidate")
                .await
                .expect("read floor"),
            Some("release-2026.9.0-rc.2".to_owned())
        );
    }

    #[tokio::test]
    async fn channel_snapshot_statements_upserts_partitions_and_enforces_incremental_install_fence()
    {
        use crate::db::{
            ChannelSummary, IndexSnapshot, RegistryIndexBuildOwnerFence, RegistryIndexInstallFence,
            ReleaseRow,
        };

        let db = Database::open_in_memory().await.expect("in-memory db");
        let registry_id = db
            .register_registry("batched-channels", &[], false)
            .await
            .expect("register registry");

        let full_partitions = vec![Some("1.0.0".to_owned()); 256];
        let initial_channel = ChannelSummary {
            name: "stable".to_owned(),
            frontier: Some("1.0.0".to_owned()),
            partitions: full_partitions,
        };
        let snapshot = IndexSnapshot {
            commit: "a".repeat(64),
            name: "batched".to_owned(),
            description: None,
            readme: None,
            refs_digest: Some("b".repeat(64)),
            packages: Vec::new(),
            releases: vec![ReleaseRow {
                semver: "1.0.0".to_owned(),
                tag_oid: "c".repeat(64),
                commit_oid: "a".repeat(64),
                signer: None,
                tagged_at: Some(100),
                pack_present: false,
            }],
            release_artifact_snapshots: Vec::new(),
            release_images: Vec::new(),
            channels: vec![initial_channel.clone()],
            roster: Vec::new(),
            roster_version: None,
            caches: Vec::new(),
            cache_stack: None,
            public_catalog_commit: None,
            public_catalog_release: None,
            support: None,
        };
        db.apply_snapshot(registry_id, &snapshot)
            .await
            .expect("apply initial snapshot");

        // Verify batched upsert statements for a full 256-partition channel do
        // not wipe all rows via `DELETE FROM channel_partitions WHERE channel_id = ?1`.
        let stmts = db
            .channel_snapshot_statements(registry_id, &[initial_channel])
            .await
            .expect("build channel snapshot statements");
        assert!(
            stmts
                .iter()
                .any(|s| s.sql.contains("INSERT INTO channel_partitions")
                    && s.sql.contains("ON CONFLICT(channel_id, bucket) DO UPDATE")),
            "expected batched ON CONFLICT DO UPDATE for channel_partitions"
        );
        assert!(
            !stmts
                .iter()
                .any(|s| s.sql == "DELETE FROM channel_partitions WHERE channel_id = ?1"),
            "full 256-bucket channel must not wipe all channel_partitions rows"
        );

        // Shrinking a channel to 2 buckets removes stale buckets cleanly.
        let mut partial_partitions = vec![None; 256];
        partial_partitions[0] = Some("1.0.0".to_owned());
        partial_partitions[42] = Some("1.0.0".to_owned());
        let partial_channel = ChannelSummary {
            name: "stable".to_owned(),
            frontier: Some("1.0.0".to_owned()),
            partitions: partial_partitions,
        };

        let status = db
            .index_status(registry_id)
            .await
            .expect("status")
            .expect("existing status");
        assert_eq!(status.generation, 1);

        // Wrong expected_generation fails atomically.
        let stale_gen_fence = RegistryIndexInstallFence {
            expected_generation: Some(Some(999)),
            expected_publication_id: None,
            build_owner: None,
        };
        assert!(
            db.update_channels_from_placement_fenced(
                registry_id,
                &[partial_channel.clone()],
                None,
                &stale_gen_fence,
            )
            .await
            .is_err(),
            "stale expected_generation must be rejected"
        );

        // Active build lease blocks unfenced incremental commit and allows the
        // matching build owner with fresh lease and matching generation.
        let now = crate::db::unix_now();
        let build_id = "1".repeat(64);
        let owner_token = "2".repeat(32);
        db.backend
            .execute(
                "INSERT INTO registry_index_build_heads
                 (registry_id, build_id, owner_token, base_generation, target_generation,
                  state, lease_expires_at, started_at, resource_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'building', ?6, ?7, 1)",
                &vals![
                    registry_id,
                    &build_id,
                    &owner_token,
                    status.generation,
                    status.generation + 1,
                    now + 300,
                    now
                ],
            )
            .await
            .expect("seed build lease");

        assert!(
            db.update_channels_from_placement(registry_id, &[partial_channel.clone()], None)
                .await
                .is_err(),
            "unfenced incremental update must be blocked while a build lease is active"
        );

        let wrong_owner_fence = RegistryIndexInstallFence {
            expected_generation: Some(Some(status.generation)),
            expected_publication_id: None,
            build_owner: Some(RegistryIndexBuildOwnerFence {
                build_id: build_id.clone(),
                owner_token: "3".repeat(32),
                now,
            }),
        };
        assert!(
            db.update_channels_from_placement_fenced(
                registry_id,
                &[partial_channel.clone()],
                None,
                &wrong_owner_fence,
            )
            .await
            .is_err(),
            "wrong build owner token must be rejected"
        );

        let valid_fence = RegistryIndexInstallFence {
            expected_generation: Some(Some(status.generation)),
            expected_publication_id: None,
            build_owner: Some(RegistryIndexBuildOwnerFence {
                build_id,
                owner_token,
                now,
            }),
        };
        db.update_channels_from_placement_fenced(
            registry_id,
            &[partial_channel],
            None,
            &valid_fence,
        )
        .await
        .expect("matching lease and generation must commit");

        let updated = db
            .index_status(registry_id)
            .await
            .expect("status")
            .expect("existing status");
        assert_eq!(updated.generation, 2);
        let rows = db
            .backend
            .query(
                "SELECT bucket, release FROM channel_partitions ORDER BY bucket",
                &[],
            )
            .await
            .expect("query partitions");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get::<i64>(0).expect("b0"), 0);
        assert_eq!(rows[1].get::<i64>(0).expect("b1"), 42);
    }
}
