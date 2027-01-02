//! Channels reads in the releases capability.

use super::*;

impl Database {
    /// Lists live channel partitions whose target owns a complete release snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_retention_channel_partitions(
        &self,
        registry_id: i64,
    ) -> Result<Vec<RetentionChannelPartitionRecord>> {
        let releases = self.list_retention_release_snapshots(registry_id).await?;
        let by_semver = releases
            .iter()
            .map(|release| (release.tag.as_str(), release))
            .collect::<std::collections::BTreeMap<_, _>>();
        let rows = self
            .backend
            .query(
                "SELECT ch.id, ch.name, cp.bucket, cp.release
                 FROM channels ch
                 JOIN channel_partitions cp ON cp.channel_id = ch.id
                 WHERE ch.registry_id = ?1 AND ch.active = 1
                 ORDER BY ch.name, cp.bucket",
                &vals![registry_id],
            )
            .await?;
        let mut partitions = Vec::new();
        for row in &rows {
            let partition_release: String = row.get(3)?;
            let Some(release) = by_semver
                .get(partition_release.as_str())
                .or_else(|| by_semver.get(normalize_release_semver(&partition_release)))
            else {
                continue;
            };
            partitions.push(RetentionChannelPartitionRecord {
                channel_id: row.get(0)?,
                channel_name: row.get(1)?,
                bucket: row.get(2)?,
                release_id: release.release_id,
                release_tag: release.tag.clone(),
                snapshot_id: release.snapshot_id.clone(),
                artifacts: release.artifacts.clone(),
            });
        }
        Ok(partitions)
    }

    /// List channels with their full partition maps.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn list_channels(&self, registry_id: i64) -> Result<Vec<ChannelSummary>> {
        let rows = self
            .backend
            .query(
                "SELECT c.id, c.name, c.frontier, p.bucket, p.release
                 FROM channels c
                 LEFT JOIN channel_partitions p ON p.channel_id = c.id
                 WHERE c.registry_id = ?1 AND c.active = 1
                 ORDER BY c.name, p.bucket",
                &vals![registry_id],
            )
            .await?;

        let mut out: Vec<ChannelSummary> = Vec::new();
        let mut current_id = None;
        for row in rows {
            let channel_id: i64 = row.get(0)?;
            if current_id != Some(channel_id) {
                out.push(ChannelSummary {
                    name: row.get(1)?,
                    frontier: row.get(2)?,
                    partitions: vec![None; 256],
                });
                current_id = Some(channel_id);
            }

            let bucket: Option<i64> = row.get(3)?;
            let release: Option<String> = row.get(4)?;
            if let (Some(bucket), Some(release), Some(channel)) = (bucket, release, out.last_mut())
                && let Ok(bucket) = usize::try_from(bucket)
                && let Some(slot) = channel.partitions.get_mut(bucket)
            {
                *slot = Some(release);
            }
        }
        Ok(out)
    }

    /// Returns the authoritative compare-and-swap generation for every channel
    /// recorded in the Hub's channel-advance ledgers for `registry_id`.
    ///
    /// Takes the maximum `new_generation` across `release_channel_advances` and
    /// `release_direct_channel_advances`, matching the compare-and-swap guard
    /// enforced by [`Database::advance_release_channel`]. Channels that have
    /// never been advanced through either ledger are omitted (generation `0`).
    ///
    /// # Errors
    ///
    /// Returns an error if a persisted generation is negative or storage fails.
    pub async fn channel_generations(
        &self,
        registry_id: i64,
    ) -> Result<std::collections::BTreeMap<String, u64>> {
        let mut generations = std::collections::BTreeMap::new();
        let standard_rows = self
            .backend
            .query(
                "SELECT channel, MAX(new_generation)
                 FROM release_channel_advances
                 WHERE registry_id = ?1
                 GROUP BY channel",
                &vals![registry_id],
            )
            .await?;
        for row in standard_rows {
            let channel: String = row.get(0)?;
            let generation: i64 = row.get(1)?;
            let generation = u64::try_from(generation)
                .context("release_channel_advances contains a negative generation")?;
            generations.insert(channel, generation);
        }

        let direct_rows = match self
            .backend
            .query(
                "SELECT channel, MAX(new_generation)
                 FROM release_direct_channel_advances
                 WHERE registry_id = ?1
                 GROUP BY channel",
                &vals![registry_id],
            )
            .await
        {
            Ok(rows) => rows,
            // Legacy pre-v34 isolated compatibility tests replay up to v8
            // without running v34; absence of the v34 table means no direct rows.
            Err(error)
                if format!("{error:#}")
                    .contains("no such table: release_direct_channel_advances") =>
            {
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        for row in direct_rows {
            let channel: String = row.get(0)?;
            let generation: i64 = row.get(1)?;
            let generation = u64::try_from(generation)
                .context("release_direct_channel_advances contains a negative generation")?;
            generations
                .entry(channel)
                .and_modify(|existing| *existing = (*existing).max(generation))
                .or_insert(generation);
        }

        Ok(generations)
    }

    /// Returns the authoritative compare-and-swap generation for `channel` in
    /// `registry_id`, or `0` if the channel has never been advanced through the
    /// Hub ledgers.
    ///
    /// # Errors
    ///
    /// Returns an error if a persisted generation is negative or storage fails.
    pub async fn channel_generation(&self, registry_id: i64, channel: &str) -> Result<u64> {
        let standard_row = self
            .backend
            .query_opt(
                "SELECT COALESCE(MAX(new_generation), 0)
                 FROM release_channel_advances
                 WHERE registry_id = ?1 AND channel = ?2",
                &vals![registry_id, channel],
            )
            .await?
            .context("COALESCE(MAX(new_generation), 0) returned no row")?;
        let standard: i64 = standard_row.get(0)?;
        let standard = u64::try_from(standard)
            .context("release_channel_advances contains a negative generation")?;

        let direct = match self
            .backend
            .query_opt(
                "SELECT COALESCE(MAX(new_generation), 0)
                 FROM release_direct_channel_advances
                 WHERE registry_id = ?1 AND channel = ?2",
                &vals![registry_id, channel],
            )
            .await
        {
            Ok(Some(row)) => {
                let value: i64 = row.get(0)?;
                u64::try_from(value)
                    .context("release_direct_channel_advances contains a negative generation")?
            }
            Ok(None) => 0,
            Err(error)
                if format!("{error:#}")
                    .contains("no such table: release_direct_channel_advances") =>
            {
                0
            }
            Err(error) => return Err(error),
        };

        Ok(standard.max(direct))
    }
}
