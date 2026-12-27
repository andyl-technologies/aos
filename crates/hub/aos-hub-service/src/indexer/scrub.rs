//! Non-destructive storage-integrity auditing decoupled from live browse freshness.
//!
//! Routine periodic indexing reuses verified immutable releases and committed
//! `registry_publication_objects` evidence in SQL so transient network blips
//! never regress a healthy `fresh` index. [`audit_registry_storage`] runs the
//! physical storage audit independently: it probes `info/refs`, direct image
//! objects, and store-backed cache objects against the indexed generation and
//! returns a structured [`StorageScrubReport`] without mutating
//! `registry_index.state`.

use anyhow::{Context as _, Result};
use aos_hub_db::db::{Database, RegistryRecord};
use sha2::{Digest as _, Sha256};

use crate::fetch::SurfaceFetch;

use super::images::{
    current_verified_publication, verify_published_system_image_object,
    verify_system_image_cache_objects, verify_system_image_object,
};
use super::is_transient_index_error;

/// Classification of one anomaly discovered during a storage scrub pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageScrubAnomalyKind {
    /// Advertised `info/refs` digest differs from the indexed generation.
    RefsDigestMismatch,
    /// A required surface or image object is absent from storage.
    MissingObject,
    /// Physical object ETag drifted from committed publication evidence.
    EtagDrift,
    /// Physical bytes or metadata disagree with the signed catalog identity.
    IntegrityMismatch,
    /// Storage transport or backend returned a retryable transient error.
    TransientReadError,
}

/// One integrity or availability finding from [`audit_registry_storage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageScrubAnomaly {
    /// Category of the observed anomaly.
    pub kind: StorageScrubAnomalyKind,
    /// Surface-relative object key associated with the anomaly.
    pub object_key: String,
    /// Human-readable error detail for operators and logs.
    pub detail: String,
}

/// Structured outcome of a non-destructive storage scrub pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageScrubReport {
    /// Registry inspected by this scrub pass.
    pub registry_id: i64,
    /// Indexed commit checked by this scrub pass.
    pub commit: String,
    /// Number of indexed releases inspected.
    pub checked_releases: usize,
    /// Number of direct image objects verified against physical storage.
    pub checked_image_objects: usize,
    /// Number of release image catalogs whose cache objects were verified.
    pub checked_cache_objects: usize,
    /// Anomalies observed; empty means every checked object matched.
    pub anomalies: Vec<StorageScrubAnomaly>,
}

impl StorageScrubReport {
    /// Returns `true` when no anomalies of any kind were observed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.anomalies.is_empty()
    }

    /// Returns `true` when at least one non-transient integrity anomaly was
    /// observed (excluding retryable transport or backend blips).
    #[must_use]
    pub fn has_integrity_anomalies(&self) -> bool {
        self.anomalies
            .iter()
            .any(|anomaly| anomaly.kind != StorageScrubAnomalyKind::TransientReadError)
    }
}

/// Audits one placement's physical storage against the registry's currently
/// indexed generation without mutating `registry_index.state`.
///
/// Operators and background scrub jobs can inspect the returned
/// [`StorageScrubReport`] to surface drift or missing objects without letting
/// transient network timeouts regress live browse freshness. When real
/// corruption requires withdrawing catalog visibility, callers can follow up
/// with [`super::index_and_record_with_options`] and
/// [`super::IndexOptions::scrub_storage`] set to `true`.
///
/// # Errors
///
/// Returns an error if the registry has no fresh indexed generation or if
/// database queries fail. Physical storage anomalies and transient backend
/// errors are captured inside [`StorageScrubReport::anomalies`].
pub async fn audit_registry_storage(
    db: &Database,
    fetch: &dyn SurfaceFetch,
    registry: &RegistryRecord,
    placement_id: i64,
) -> Result<StorageScrubReport> {
    let status = db
        .index_status(registry.id)
        .await?
        .context("registry has no index status to audit")?;
    anyhow::ensure!(
        status.state == "fresh",
        "registry index state '{}' is not fresh",
        status.state
    );
    let commit = status
        .last_indexed_commit
        .context("registry has no indexed commit to audit")?;
    let expected_refs = db
        .refs_digest(registry.id)
        .await?
        .context("registry has no indexed refs digest to audit")?;

    let mut report = StorageScrubReport {
        registry_id: registry.id,
        commit: commit.clone(),
        checked_releases: 0,
        checked_image_objects: 0,
        checked_cache_objects: 0,
        anomalies: Vec::new(),
    };

    match fetch.fetch("info/refs").await {
        Ok(Some(bytes)) => {
            let observed = hex::encode(Sha256::digest(&bytes));
            if observed != expected_refs {
                report.anomalies.push(StorageScrubAnomaly {
                    kind: StorageScrubAnomalyKind::RefsDigestMismatch,
                    object_key: "info/refs".to_string(),
                    detail: format!(
                        "advertised info/refs digest {observed} differs from indexed {expected_refs}"
                    ),
                });
            }
        }
        Ok(None) => {
            report.anomalies.push(StorageScrubAnomaly {
                kind: StorageScrubAnomalyKind::MissingObject,
                object_key: "info/refs".to_string(),
                detail: "info/refs is absent from placement storage".to_string(),
            });
            return Ok(report);
        }
        Err(error) => {
            report
                .anomalies
                .push(classify_storage_anomaly("info/refs", &error));
            return Ok(report);
        }
    }

    let publication =
        current_verified_publication(db, registry.id, Some(placement_id), &commit, &expected_refs)
            .await
            .ok()
            .flatten();

    let mut snapshot_leases = Vec::new();
    let audit_result = async {
        let roots = db.list_system_image_roots(registry.id).await?;
        for (object_key, sha256, byte_size) in roots {
            report.checked_image_objects += 1;
            let result = match &publication {
                Some((publication_id, pub_placement_id)) => {
                    verify_published_system_image_object(
                        db,
                        fetch,
                        publication_id,
                        *pub_placement_id,
                        object_key.clone(),
                        sha256,
                        byte_size,
                        true,
                    )
                    .await
                }
                None => {
                    verify_system_image_object(
                        fetch,
                        object_key.clone(),
                        sha256,
                        byte_size,
                        &mut snapshot_leases,
                    )
                    .await
                }
            };
            if let Err(error) = result {
                report
                    .anomalies
                    .push(classify_storage_anomaly(&object_key, &error));
            }
        }

        let release_images = db.list_release_image_snapshots(registry.id).await?;
        report.checked_releases = release_images.len();
        for catalog in &release_images {
            report.checked_cache_objects += catalog.images.len();
            if let Err(error) = verify_system_image_cache_objects(
                db,
                fetch,
                publication.as_ref(),
                &catalog.images,
                &mut snapshot_leases,
                true,
            )
            .await
            {
                report.anomalies.push(classify_storage_anomaly(
                    &format!("release:{}:cache", catalog.release_tag),
                    &error,
                ));
            }
        }

        Ok::<(), anyhow::Error>(())
    }
    .await;

    let release_leases = db.release_image_snapshot_leases(&snapshot_leases).await;
    match (audit_result, release_leases) {
        (Ok(()), Ok(())) => Ok(report),
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error.context("releasing scrub snapshot leases")),
    }
}

fn classify_storage_anomaly(object_key: &str, error: &anyhow::Error) -> StorageScrubAnomaly {
    let detail = format!("{error:#}");
    let kind = if is_transient_index_error(error) {
        StorageScrubAnomalyKind::TransientReadError
    } else if detail.contains("changed after publication") || detail.contains("changed while") {
        StorageScrubAnomalyKind::EtagDrift
    } else if detail.contains("is unavailable")
        || detail.contains("is missing")
        || detail.contains("is absent")
    {
        StorageScrubAnomalyKind::MissingObject
    } else {
        StorageScrubAnomalyKind::IntegrityMismatch
    };
    StorageScrubAnomaly {
        kind,
        object_key: object_key.to_string(),
        detail,
    }
}
