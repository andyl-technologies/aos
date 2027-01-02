//! Channels mutations in the releases capability.

use super::*;

impl Database {
    /// Replace a registry's channels (and partitions) without touching the
    /// rest of the index.
    ///
    /// This is the write half of the incremental channel refresh: when the
    /// ref advertisement is unchanged, only the mutable channel partitions
    /// need re-verifying, so only `channels`/`channel_partitions` are
    /// rewritten (in one transaction) and `registry_index.indexed_at` is
    /// bumped. Everything else — packages, releases, roster, caches — is
    /// left untouched.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure; the transaction rolls back.
    pub async fn update_channels(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
    ) -> Result<()> {
        self.update_channels_from_placement(registry_id, channels, None)
            .await
    }

    /// The recorded anti-rollback floor for one channel, when set.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn channel_floor(&self, registry_id: i64, channel: &str) -> Result<Option<String>> {
        self.backend
            .query_opt(
                "SELECT floor FROM channel_floors WHERE registry_id = ?1 AND channel = ?2",
                &vals![registry_id, channel],
            )
            .await
            .context("loading channel floor")?
            .map(|row| row.get(0))
            .transpose()
    }

    /// Set (or overwrite) the anti-rollback floor for one channel.
    ///
    /// Callers are responsible for only ever *raising* the floor; this
    /// method records whatever it is given.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn set_channel_floor(
        &self,
        registry_id: i64,
        channel: &str,
        floor: &str,
    ) -> Result<()> {
        self.backend
            .execute(
                "INSERT INTO channel_floors (registry_id, channel, floor)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(registry_id, channel) DO UPDATE SET floor = excluded.floor",
                &vals![registry_id, channel, floor],
            )
            .await?;
        Ok(())
    }

    /// Replaces channels from one exact authoritative placement.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-authoritative source, missing parent index,
    /// stale generation, or database failure.
    pub async fn update_channels_from_placement(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
        indexed_placement_id: Option<i64>,
    ) -> Result<()> {
        self.update_channels_from_placement_fenced(
            registry_id,
            channels,
            indexed_placement_id,
            &RegistryIndexInstallFence::default(),
        )
        .await
    }

    /// Replaces channels from one exact authoritative placement while atomically
    /// enforcing the registry index build lease, publication head pin, and
    /// expected generation CAS inside the commit transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-authoritative source, missing parent index,
    /// expired/superseded build lease, changed publication head, stale
    /// generation, or database failure.
    pub async fn update_channels_from_placement_fenced(
        &self,
        registry_id: i64,
        channels: &[ChannelSummary],
        indexed_placement_id: Option<i64>,
        install_fence: &RegistryIndexInstallFence,
    ) -> Result<()> {
        self.assert_registry_index_mutation_source(registry_id, indexed_placement_id)
            .await?;
        let current = self
            .backend
            .query_opt(
                "SELECT content_digest, generation, refs_digest, last_indexed_commit
                 FROM registry_index
                 WHERE registry_id = ?1 AND generation > 0 AND content_digest IS NOT NULL",
                &vals![registry_id],
            )
            .await?
            .context("incremental index has no immutable parent generation")?;
        let previous_digest: String = current.get(0)?;
        let current_generation: i64 = current.get(1)?;
        let current_refs_digest: Option<String> = current.get(2)?;
        let current_commit: Option<String> = current.get(3)?;
        let expected_generation = match install_fence.expected_generation {
            Some(Some(expected)) => expected,
            Some(None) => bail!("incremental index requires an existing parent generation"),
            None => current_generation,
        };
        let (install_pre_guards, install_post_pins) =
            Self::registry_index_install_fence_statements(
                registry_id,
                Some(expected_generation),
                install_fence,
                current_refs_digest.as_deref(),
                current_commit.as_deref(),
                true,
            )?;
        let content_digest = incremental_index_digest(&previous_digest, channels)?;
        let registry = self
            .registry_by_id(registry_id)
            .await?
            .context("indexed registry does not exist")?;
        let indexed_at = unix_now();
        let mut stmts = vec![Self::registry_index_mutation_guard(
            registry_id,
            indexed_placement_id,
        )];
        stmts.extend(install_pre_guards);
        stmts.push(
            Statement::new(
                "UPDATE registry_index
             SET indexed_at = ?2, generation = generation + 1, content_digest = ?3
             WHERE registry_id = ?1 AND generation = ?5 AND generation > 0 AND content_digest = ?4",
                vals![
                    registry_id,
                    indexed_at,
                    content_digest,
                    previous_digest,
                    expected_generation
                ]
                .to_vec(),
            )
            .expecting(1),
        );
        stmts.extend(install_post_pins);
        stmts.extend(
            self.channel_snapshot_statements(registry_id, channels)
                .await?
                .into_iter()
                .map(Statement::unchecked),
        );
        if registry.org_id.is_some() {
            let commit = current_commit.context("incremental index has no indexed commit")?;
            let event = aos_hub_model::webhook::WebhookEvent::IndexCompleted {
                registry: registry.slug.clone(),
                commit,
                packages: self.count_packages(registry_id).await?,
                releases: self.list_releases(registry_id).await?.len(),
                channels: channels.len(),
                incremental: true,
                at: indexed_at,
            };
            let dedupe_key = serde_json::to_string(&serde_json::json!([
                registry.slug.as_str(),
                event.event_type(),
                content_digest.as_str()
            ]))?;
            stmts.push(
                Self::operational_webhook_event_insert_statement(
                    &registry,
                    &event,
                    Some(&dedupe_key),
                    indexed_at,
                )?
                .unchecked(),
            );
        }
        stmts.extend(
            self.channel_floor_guard_statements(registry_id, channels)
                .await?,
        );
        self.backend.checked_batch(&stmts).await
    }
}
