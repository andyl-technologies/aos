//! Legacy mirror-import row decoding, startup index backfill, and mirror config deletion.
//!
//! Historical `mirror_import_objects` rows remain readable for startup index
//! backfill, logical snapshot classification/replay, and fail-closed checks
//! when deleting a registry's mirror configuration.

use anyhow::{Context as _, Result, ensure};

use crate::backend::CheckedStatement;
use crate::mirror_work::MirrorOriginal;
use crate::mirror_work::MirrorProgress;
use crate::mirror_work::digest;

use super::Database;

/// Holds one validated historical mirror-import original and its observations.
#[derive(Clone, Debug)]
pub struct MirrorImportRecord {
    /// Complete immutable source and destination selection.
    pub original: MirrorOriginal,
    /// Positive bounded Worker observations, if any.
    pub progress: Option<MirrorProgress>,
    /// Logical phase independent of any scheduler lease.
    pub state: String,
    /// Exact committed original/final evidence digest, if terminal.
    pub commit_digest: Option<String>,
    /// Generation of an atomic catalogue/accounting commit; absent for legacy journals.
    pub publication_commit_version: Option<i64>,
    /// Original SQL admission time.
    pub created_at: i64,
    /// Time of the most recent positive observation.
    pub updated_at: i64,
}

impl MirrorImportRecord {
    /// Decodes and validates one stored row before lifecycle or snapshot use.
    ///
    /// # Errors
    /// Returns an error for a changed original/digest or inconsistent progress.
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        job_id: &str,
        registry_id: i64,
        original_digest: &str,
        original_json: &str,
        progress_json: Option<&str>,
        state: &str,
        commit_digest: Option<&str>,
        created_at: i64,
        updated_at: i64,
    ) -> Result<Self> {
        ensure!(
            original_json.len() <= 64 * 1024,
            "mirror original exceeds its stored bound"
        );
        ensure!(
            progress_json.is_none_or(|value| value.len() <= 256 * 1024),
            "mirror progress exceeds its stored bound"
        );
        let original: MirrorOriginal = serde_json::from_str(original_json)?;
        original.validate()?;
        ensure!(
            original.job_id == job_id
                && original.registry_id == registry_id
                && digest(&original)? == original_digest
                && serde_json::to_string(&original)? == original_json,
            "stored mirror original changed identity or representation"
        );
        let progress: Option<MirrorProgress> =
            progress_json.map(serde_json::from_str).transpose()?;
        if let Some(progress) = &progress {
            progress.validate(&original)?;
            ensure!(
                Some(serde_json::to_string(progress)?).as_deref() == progress_json,
                "stored mirror progress is noncanonical"
            );
        }
        let expected_state = match progress.as_ref() {
            Some(progress) if progress.destination.is_some() && commit_digest.is_some() => {
                "committed"
            }
            Some(progress) if progress.destination.is_some() => "published",
            Some(progress) if progress.verified.is_some() => "staged_verified",
            _ => "admitted",
        };
        ensure!(
            state == expected_state && created_at > 0 && updated_at >= created_at,
            "stored mirror lifecycle is inconsistent"
        );
        if let Some(commit) = commit_digest {
            ensure!(
                progress
                    .as_ref()
                    .context("mirror commit has no progress")?
                    .commit_digest(&original)?
                    == commit,
                "stored mirror commit changed its positive proof"
            );
        }
        Ok(Self {
            original,
            progress,
            state: state.into(),
            commit_digest: commit_digest.map(str::to_owned),
            publication_commit_version: None,
            created_at,
            updated_at,
        })
    }

    /// Validates generation 6 indexed identity against the complete original.
    ///
    /// # Errors
    /// Returns an error for missing backfill, changed paths/digests or operation.
    pub fn validate_index(
        &self,
        source_path: Option<&str>,
        source_path_digest: Option<&str>,
        copy_operation_id: Option<&str>,
    ) -> Result<()> {
        ensure!(
            source_path == Some(self.original.path.as_str())
                && source_path_digest == Some(self.original.source_path_digest().as_str())
                && copy_operation_id == self.original.copy_operation_id.as_deref(),
            "mirror indexed identity changed its retained original"
        );
        Ok(())
    }

    /// Checks whether a terminal qualifier belongs to the atomic publication contract.
    ///
    /// # Errors
    /// Returns an error for a future version or a qualifier on nonterminal progress.
    pub fn validate_publication_commit_version(&self, version: Option<i64>) -> Result<()> {
        ensure!(
            version.is_none_or(|version| version == 7 && self.state == "committed"),
            "mirror logical publication qualifier differs"
        );
        Ok(())
    }
}

impl Database {
    /// Deletes one exact mirror configuration without recycling parent authority.
    ///
    /// # Errors
    /// Returns an error while an original is retained or the transactional
    /// source/registry generation fence changes during deletion.
    pub(super) async fn delete_mirror_configuration(
        &self,
        registry_id: i64,
        expected_source_version: Option<i64>,
    ) -> Result<bool> {
        let Some(source) = self.registry_mirror(registry_id).await? else {
            return Ok(false);
        };
        if expected_source_version.is_some_and(|version| version != source.resource_version) {
            return Ok(false);
        }
        let registry = self
            .registry_by_id(registry_id)
            .await?
            .context("mirror registry disappeared")?;
        ensure!(
            self.backend
                .query_opt(
                    "SELECT 1 FROM mirror_import_objects WHERE registry_id = ?1 LIMIT 1",
                    &vals![registry_id]
                )
                .await?
                .is_none(),
            "mirror configuration retains an unresolved or unacknowledged original"
        );
        self.backend
            .checked_batch(&[
                CheckedStatement::exact(
                    "UPDATE registries SET resource_version = resource_version + 1, updated_at = ?3
                   WHERE id = ?1 AND resource_version = ?2
                     AND NOT EXISTS (SELECT 1 FROM mirror_import_objects WHERE registry_id = ?1)",
                    vals![registry_id, registry.resource_version, super::unix_now()],
                    1,
                ),
                CheckedStatement::exact(
                    "DELETE FROM mirror_sources WHERE registry_id = ?1 AND resource_version = ?2
                   AND NOT EXISTS (SELECT 1 FROM mirror_import_objects WHERE registry_id = ?1)",
                    vals![registry_id, source.resource_version],
                    1,
                ),
            ])
            .await?;
        Ok(true)
    }

    /// Backfills legacy exact path indexes before any initialized DB is exposed.
    ///
    /// Each bounded keyset page is decoded through the historical typed model.
    /// A conflict leaves all originals intact and refuses startup; a restart
    /// repeats only missing metadata indexes, never provider operations.
    pub(super) async fn backfill_mirror_import_index(&self) -> Result<()> {
        let mut cursor = String::new();
        loop {
            let rows = self
                .backend
                .query(
                    "SELECT job_id, registry_id, original_digest, original_json, progress_json, state, commit_digest, created_at, updated_at, copy_operation_id FROM mirror_import_objects WHERE source_path IS NULL AND job_id > ?1 ORDER BY job_id LIMIT 128",
                    &vals![cursor],
                )
                .await?;
            if rows.is_empty() {
                break;
            }
            for row in rows {
                let record = MirrorImportRecord::decode(
                    &row.get::<String>(0)?,
                    row.get(1)?,
                    &row.get::<String>(2)?,
                    &row.get::<String>(3)?,
                    row.get::<Option<String>>(4)?.as_deref(),
                    &row.get::<String>(5)?,
                    row.get::<Option<String>>(6)?.as_deref(),
                    row.get(7)?,
                    row.get(8)?,
                )?;
                ensure!(
                    record.original.copy_operation_id.is_none()
                        && row.get::<Option<String>>(9)?.is_none(),
                    "mirror generation 6 operation is missing its atomic source index"
                );
                cursor = record.original.job_id.clone();
                let source_path_digest = record.original.source_path_digest();
                let expected_digest = digest(&record.original)?;
                let updated = self
                    .backend
                    .execute(
                        "UPDATE mirror_import_objects SET source_path = ?2, source_path_digest = ?3, copy_operation_id = ?4 WHERE job_id = ?1 AND original_digest = ?5 AND source_path IS NULL",
                        &vals![
                            record.original.job_id,
                            record.original.path,
                            source_path_digest,
                            record.original.copy_operation_id,
                            expected_digest
                        ],
                    )
                    .await?;
                if updated == 0 {
                    // Another replica may have backfilled this exact row concurrently;
                    // verify the persisted index matches identically and fail closed on any drift.
                    let existing = self
                        .backend
                        .query_opt(
                            "SELECT original_digest, source_path, source_path_digest, copy_operation_id FROM mirror_import_objects WHERE job_id = ?1",
                            &vals![record.original.job_id],
                        )
                        .await?
                        .context("mirror import object disappeared during startup backfill")?;
                    ensure!(
                        existing.get::<String>(0)? == expected_digest
                            && existing.get::<Option<String>>(1)?.as_deref()
                                == Some(record.original.path.as_str())
                            && existing.get::<Option<String>>(2)?.as_deref()
                                == Some(source_path_digest.as_str())
                            && existing.get::<Option<String>>(3)?
                                == record.original.copy_operation_id,
                        "concurrent mirror import backfill diverged from original record"
                    );
                }
            }
        }
        Ok(())
    }
}
