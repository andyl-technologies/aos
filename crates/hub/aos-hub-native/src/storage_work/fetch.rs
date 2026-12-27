//! Bounded OCI range observations retaining their physical source identity.
//!
//! The public streaming adapter returns only bytes and ordinary response facts.
//! Native control collectors additionally retain the exact guarded incarnation
//! across every page; no extra provider body route is introduced.

use anyhow::{Context as _, Result, bail};
use aos_hub_db::storage_work::StorageWorkOperation;
use aos_hub_db::storage_work::StorageWorkOutcome;
use aos_hub_db::storage_work::protected_inspection::ProtectedInspectionSource;
use aos_hub_service::fetch::StreamedRead;
use base64::Engine as _;

use super::HybridSurfaceFetch;

impl HybridSurfaceFetch {
    pub(super) async fn inspect_oci_range_source(
        &self,
        path: &str,
        (start, end): (u64, u64),
    ) -> Result<Option<(StreamedRead, Option<ProtectedInspectionSource>)>> {
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_oci_blob_path(path),
            "hybrid range reads require a canonical OCI blob"
        );
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectOciRange {
                path: path.into(),
                start,
                end,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::OciRange {
                source,
                content_base64,
                guarded_source,
                ..
            } => Ok(Some((
                StreamedRead {
                    body: axum::body::Body::from(
                        base64::engine::general_purpose::STANDARD
                            .decode(content_base64)
                            .context("decoding OCI range from storage Worker")?,
                    ),
                    total: source.size,
                    range: Some((start, end)),
                    strong_etag: Some(source.etag),
                    snapshot_lease_id: None,
                },
                guarded_source,
            ))),
            _ => bail!("storage Worker returned an unexpected OCI range result"),
        }
    }

    pub(super) async fn inspect_release_catalog_range_source(
        &self,
        path: &str,
        (start, end): (u64, u64),
    ) -> Result<Option<(StreamedRead, Option<ProtectedInspectionSource>)>> {
        anyhow::ensure!(
            aos_hub_db::storage_work::admitted_release_catalog_path(path),
            "hybrid release catalog range reads require a canonical release-catalog.json path"
        );
        let plan = self.work.plan_for_placement(
            &self.placement,
            &self.binding,
            StorageWorkOperation::InspectReleaseCatalogRange {
                path: path.into(),
                start,
                end,
            },
            aos_hub_model::clock::now_unix_secs(),
        )?;
        let result = self.execute(&plan).await?;
        match result.outcome {
            StorageWorkOutcome::NotFound => Ok(None),
            StorageWorkOutcome::ReleaseCatalogRange {
                source,
                content_base64,
                guarded_source,
                ..
            } => Ok(Some((
                StreamedRead {
                    body: axum::body::Body::from(
                        base64::engine::general_purpose::STANDARD
                            .decode(content_base64)
                            .context("decoding release catalog range from storage Worker")?,
                    ),
                    total: source.size,
                    range: Some((start, end)),
                    strong_etag: Some(source.etag),
                    snapshot_lease_id: None,
                },
                guarded_source,
            ))),
            _ => bail!("storage Worker returned an unexpected release catalog range result"),
        }
    }
}

/// Reports whether `cursor` is a sealed HMAC-signed continuation token
/// (`<base64url>.<64-hex>`) rather than a lexicographic key cursor.
fn is_sealed_opaque_cursor(cursor: &str) -> bool {
    let Some((payload, sig)) = cursor.split_once('.') else {
        return false;
    };
    !payload.is_empty() && sig.len() == 64 && sig.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Validates strict pagination ordering for one remote `ListPage` reply (`RUN-6`):
///
/// - Every returned key is non-empty, begins with `prefix`, and is strictly
///   increasing (`prev < next`).
/// - When `requested_cursor` is a key cursor, every returned key strictly
///   follows it (`first_key > requested_cursor`).
/// - A `Some(next_cursor)` must be non-empty, occur only on a non-empty page,
///   differ from `requested_cursor`, and (when key-ordered) strictly advance
///   past the last returned key (`next_cursor > last_key`).
///
/// # Errors
///
/// Returns an error if keys are empty, out of order, duplicated, precede or
/// equal the requested cursor, or if `next_cursor` is empty or fails to
/// advance strictly past the last returned key.
pub(crate) fn validate_list_page_ordering(
    prefix: &str,
    requested_cursor: Option<&str>,
    paths: &[String],
    next_cursor: Option<&str>,
) -> Result<()> {
    let mut previous: Option<&str> = None;
    for path in paths {
        anyhow::ensure!(
            !path.is_empty(),
            "storage Worker listed an empty object key"
        );
        anyhow::ensure!(
            path.starts_with(prefix),
            "storage Worker listed a key outside the requested prefix"
        );
        if let Some(prev) = previous {
            anyhow::ensure!(
                prev < path.as_str(),
                "storage Worker list page keys are not strictly increasing"
            );
        }
        previous = Some(path.as_str());
    }
    if let (Some(req), Some(first)) = (requested_cursor, paths.first())
        && !is_sealed_opaque_cursor(req)
    {
        anyhow::ensure!(
            first.as_str() > req,
            "storage Worker list page returned keys at or before the requested cursor"
        );
    }
    if let Some(next) = next_cursor {
        anyhow::ensure!(
            !next.is_empty(),
            "storage Worker returned an empty next cursor"
        );
        let Some(last) = paths.last() else {
            bail!("storage Worker returned an empty non-terminal page");
        };
        anyhow::ensure!(
            Some(next) != requested_cursor,
            "storage Worker list page repeated the requested cursor"
        );
        if !is_sealed_opaque_cursor(next) {
            anyhow::ensure!(
                next > last.as_str(),
                "storage Worker list page next cursor does not strictly advance past the last returned key"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_list_page_ordering;

    #[test]
    fn list_page_ordering_enforces_strict_keys_after_cursor_and_advancing_next_cursor() {
        // Valid page strictly after requested cursor with next_cursor strictly > last key.
        validate_list_page_ordering(
            "nar/",
            Some("nar/01"),
            &["nar/02".into(), "nar/03".into()],
            Some("nar/04"),
        )
        .unwrap();

        // Terminal page with no next_cursor is valid.
        validate_list_page_ordering("nar/", Some("nar/03"), &["nar/04".into()], None).unwrap();

        // Out-of-order or duplicate keys are rejected.
        assert!(
            validate_list_page_ordering("nar/", None, &["nar/02".into(), "nar/01".into()], None)
                .is_err()
        );
        assert!(
            validate_list_page_ordering("nar/", None, &["nar/02".into(), "nar/02".into()], None)
                .is_err()
        );

        // Keys at or before requested cursor are rejected.
        assert!(
            validate_list_page_ordering("nar/", Some("nar/02"), &["nar/02".into()], None).is_err()
        );
        assert!(
            validate_list_page_ordering("nar/", Some("nar/02"), &["nar/01".into()], None).is_err()
        );

        // Empty next_cursor or next_cursor not strictly > last key is rejected.
        assert!(validate_list_page_ordering("nar/", None, &["nar/02".into()], Some("")).is_err());
        assert!(
            validate_list_page_ordering("nar/", None, &["nar/02".into()], Some("nar/02")).is_err()
        );
        assert!(
            validate_list_page_ordering("nar/", None, &["nar/02".into()], Some("nar/01")).is_err()
        );

        // Sealed HMAC continuation tokens remain accepted while keys are still strictly ordered.
        let sealed = format!("eyJwYWdlIjoxfQ.{}", "a".repeat(64));
        validate_list_page_ordering(
            "nar/",
            None,
            &["nar/01".into(), "nar/02".into()],
            Some(&sealed),
        )
        .unwrap();
    }
}
