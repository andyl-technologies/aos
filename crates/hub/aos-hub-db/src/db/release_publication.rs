//! Release-scoped publication admission and continuity.
//!
//! These operations turn ordinary ready registry publications into a
//! fail-closed release protocol. Each transition is an atomic `INSERT SELECT`
//! whose joins prove the complete predecessor chain inside the database.
//!
//! # Channel advances
//!
//! A channel advance is a generation compare-and-swap over one partition
//! range. The evidence that authorizes it depends on which of the bundle's
//! pinned deployments executes the advance:
//!
//! ```text
//! executing deployment             required evidence
//! bundle.production_deployment_id  release_promotions row for the receipt
//! bundle.staging_deployment_id     committed staging publication receipt
//!   (only when it differs from production)
//! any other deployment             rejected
//! ```
//!
//! Channel names are a kind (`edge`, `candidate`, `stable`) with an optional
//! per-train suffix; see [`is_release_channel_name`].

use anyhow::{Context, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::version::ReleaseId;

use crate::backend::CheckedStatement;

use super::{Database, portable_relational_id, validate_key_bytes};

/// SQL predicate matching a committed registry publication head, including one
/// retired by a newer committed publication (`state = 'retired'` with
/// `completed_at IS NOT NULL` and no failed/unready required placement).
const COMMITTED_PUBLICATION_PREDICATE: &str = "(publication.state = 'ready'
  OR (publication.state = 'retired'
    AND publication.completed_at IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM registry_publication_placements failed_pp
       WHERE failed_pp.publication_id = publication.publication_id
         AND failed_pp.required = 1
         AND failed_pp.state NOT IN ('ready', 'retired'))))";

/// Builds the committed-only timestamp admission statement (`PUB-R1`).
///
/// Only committed publications (`ready`, or `retired` with `completed_at IS
/// NOT NULL` and no failed required placement) may consume a monotonic
/// timestamp version, preventing failed publications from burning versions.
pub(super) fn timestamp_publication_admission(
    input: &NewReleaseTimestampPublication,
    now: i64,
) -> Result<CheckedStatement> {
    validate_timestamp(input)?;
    Ok(CheckedStatement::exact(
        format!(
            "INSERT INTO release_timestamp_publications
               (registry_id, snapshot_digest, snapshot_version,
                timestamp_version, timestamp_digest, publication_id,
                committed_at)
                 SELECT publication.registry_id, ?2, ?3, ?4, ?5,
                    publication.publication_id, ?7
               FROM registry_publications publication
              WHERE publication.publication_id = ?6
                AND publication.registry_id = ?1
                AND {COMMITTED_PUBLICATION_PREDICATE}
                AND EXISTS (SELECT 1 FROM registry_publication_objects declared
                    JOIN surface_objects object ON object.id = declared.surface_object_id
                   WHERE declared.publication_id = publication.publication_id
                     AND object.object_key = ?8
                     AND declared.object_kind = 'mutable_pointer'
                     AND ('sha256:' || declared.expected_hash) = ?5)
                AND EXISTS (SELECT 1 FROM registry_publication_objects declared
                    JOIN surface_objects object ON object.id = declared.surface_object_id
                   WHERE declared.publication_id = publication.publication_id
                     AND object.object_key = ?9
                     AND declared.object_kind = 'immutable'
                     AND ('sha256:' || declared.expected_hash) = ?2)
                AND ?4 = COALESCE((SELECT MAX(timestamp_version) + 1
                    FROM release_timestamp_publications WHERE registry_id = ?1), 1)"
        ),
        vals![
            input.registry_id,
            input.snapshot_digest,
            input.snapshot_version,
            input.timestamp_version,
            input.timestamp_digest,
            input.publication_id,
            now,
            input.timestamp_path,
            input.snapshot_path
        ],
        1,
    ))
}

/// Validates timestamp object bindings and monotonic next-version availability
/// before freezing a staged release without consuming a timestamp row prior to
/// publication commit (`PUB-R1`).
pub(super) fn timestamp_publication_precondition(
    input: &NewReleaseTimestampPublication,
) -> Result<CheckedStatement> {
    validate_timestamp(input)?;
    Ok(CheckedStatement::exact(
        format!(
            "UPDATE registry_publications
                SET state = state
              WHERE publication_id = ?6
                AND registry_id = ?1
                AND (state IN ('preparing', 'writing_pointers')
                  OR (state = 'ready'
                    OR (state = 'retired'
                      AND completed_at IS NOT NULL
                      AND NOT EXISTS (
                        SELECT 1 FROM registry_publication_placements failed_pp
                         WHERE failed_pp.publication_id = registry_publications.publication_id
                           AND failed_pp.required = 1
                           AND failed_pp.state NOT IN ('ready', 'retired')))))
                AND EXISTS (SELECT 1 FROM registry_publication_objects declared
                    JOIN surface_objects object ON object.id = declared.surface_object_id
                   WHERE declared.publication_id = registry_publications.publication_id
                     AND object.object_key = ?7
                     AND declared.object_kind = 'mutable_pointer'
                     AND ('sha256:' || declared.expected_hash) = ?5)
                AND EXISTS (SELECT 1 FROM registry_publication_objects declared
                    JOIN surface_objects object ON object.id = declared.surface_object_id
                   WHERE declared.publication_id = registry_publications.publication_id
                     AND object.object_key = ?8
                     AND declared.object_kind = 'immutable'
                     AND ('sha256:' || declared.expected_hash) = ?2)
                AND ?4 = COALESCE((SELECT MAX(timestamp_version) + 1
                    FROM release_timestamp_publications WHERE registry_id = ?1), 1)"
        ),
        vals![
            input.registry_id,
            input.snapshot_digest,
            input.snapshot_version,
            input.timestamp_version,
            input.timestamp_digest,
            input.publication_id,
            input.timestamp_path,
            input.snapshot_path
        ],
        1,
    ))
}

/// Immutable identity admitted for one release bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleaseBundle {
    /// SHA-256 identity of the canonical bundle inventory.
    pub bundle_digest: String,
    /// Registry containing the bundle's immutable objects.
    pub registry_id: i64,
    /// Human-facing immutable release identifier.
    pub release_id: String,
    /// SHA-256 identity of the signed release manifest.
    pub manifest_digest: String,
    /// Signed registry commit from which this release was assembled.
    pub registry_base_commit: String,
    /// Deployment allowed to issue the staging receipt.
    pub staging_deployment_id: String,
    /// Deployment allowed to issue the production receipt.
    pub production_deployment_id: String,
}

/// Persisted immutable release identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBundleRecord {
    /// Bundle digest.
    pub bundle_digest: String,
    /// Owning registry id.
    pub registry_id: i64,
    /// Immutable release id.
    pub release_id: String,
    /// Signed release-manifest digest.
    pub manifest_digest: String,
    /// Frozen registry base commit.
    pub registry_base_commit: String,
    /// Expected staging deployment.
    pub staging_deployment_id: String,
    /// Expected production deployment.
    pub production_deployment_id: String,
}

/// Persisted environment-signed publication receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseBundlePublicationRecord {
    /// Bundle digest.
    pub bundle_digest: String,
    /// Owning registry id.
    pub registry_id: i64,
    /// `staging` or `production`.
    pub environment: String,
    /// Generic registry publication id.
    pub publication_id: String,
    /// Deployment that issued the receipt.
    pub deployment_id: String,
    /// Receipt digest.
    pub receipt_digest: String,
    /// Canonical signed receipt JSON.
    pub receipt_json: String,
    /// Exact staging predecessor for production.
    pub staging_receipt_digest: Option<String>,
    /// Commit time as Unix seconds.
    pub committed_at: i64,
}

/// One environment publication of an admitted bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleaseBundlePublication {
    /// Admitted bundle identity.
    pub bundle_digest: String,
    /// Registry repeated for same-registry enforcement.
    pub registry_id: i64,
    /// `staging` or `production`.
    pub environment: String,
    /// Ready generic registry publication proving exact uploaded bytes.
    pub publication_id: String,
    /// Deployment issuing the signed receipt.
    pub deployment_id: String,
    /// SHA-256 identity of the canonical signed receipt.
    pub receipt_digest: String,
    /// Canonical signed receipt bytes encoded as UTF-8 JSON.
    pub receipt_json: String,
    /// Exact staging receipt promoted into production.
    pub staging_receipt_digest: Option<String>,
}

/// Qualification result for the exact staged bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleaseQualification {
    /// Admitted bundle identity.
    pub bundle_digest: String,
    /// Staging receipt whose public bytes were tested.
    pub staging_receipt_digest: String,
    /// Canonical signed staging receipt imported across environments.
    pub staging_receipt_json: String,
    /// SHA-256 identity of the canonical qualification receipt.
    pub qualification_digest: String,
    /// Canonical signed qualification receipt as UTF-8 JSON.
    pub receipt_json: String,
}

/// Completed staging-to-production promotion chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleasePromotion {
    /// Admitted bundle identity.
    pub bundle_digest: String,
    /// Staging publication admitted for the bundle.
    pub staging_receipt_digest: String,
    /// Qualification admitted for that staging receipt.
    pub qualification_digest: String,
    /// Production publication admitted for the same bundle.
    pub production_receipt_digest: String,
}

/// One online timestamp metadata publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleaseTimestampPublication {
    /// Registry containing the timestamp and referenced snapshot.
    pub registry_id: i64,
    /// SHA-256 identity of immutable snapshot metadata.
    pub snapshot_digest: String,
    /// Version declared by the referenced snapshot.
    pub snapshot_version: i64,
    /// Strictly increasing timestamp version.
    pub timestamp_version: i64,
    /// SHA-256 identity of canonical signed timestamp metadata.
    pub timestamp_digest: String,
    /// Ready generic publication containing the exact timestamp bytes.
    pub publication_id: String,
    /// Mutable surface path containing the exact timestamp bytes.
    pub timestamp_path: String,
    /// Immutable surface path containing the exact snapshot bytes.
    pub snapshot_path: String,
}

/// One compare-and-swap channel advance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReleaseChannelOperation {
    /// Registry owning the channel.
    pub registry_id: i64,
    /// Deployment executing the advance; selects the authorizing evidence.
    pub deployment_id: String,
    /// Channel name accepted by [`is_release_channel_name`].
    pub channel: String,
    /// Generation the caller observed before the advance.
    pub prior_generation: i64,
    /// Inclusive rollout partition start.
    pub first_partition: i64,
    /// Inclusive rollout partition end.
    pub last_partition: i64,
    /// Release manifest selected by the channel.
    pub manifest_digest: String,
    /// This deployment's publication receipt authorizing the selection.
    ///
    /// On the production deployment this is the promoted production receipt;
    /// on the staging deployment it is the committed staging receipt. The
    /// signed channel receipt carries it as `publication_receipt_digest`.
    pub publication_receipt_digest: String,
    /// SHA-256 identity of the canonical channel operation.
    pub operation_digest: String,
    /// Canonical signed channel receipt as UTF-8 JSON.
    pub receipt_json: String,
}

/// Persisted compare-and-swap channel operation and signed receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseChannelOperationRecord {
    /// Expected prior generation.
    pub prior_generation: i64,
    /// Inclusive first changed partition.
    pub first_partition: i64,
    /// Inclusive final changed partition.
    pub last_partition: i64,
    /// Release manifest selected by the operation.
    pub manifest_digest: String,
    /// Publication receipt of the deployment that authorized the operation.
    pub publication_receipt_digest: String,
    /// Digest of the signed channel receipt.
    pub operation_digest: String,
    /// Canonical signed channel receipt.
    pub receipt_json: String,
}

/// SQL predicate proving that deployment `?5` may advance a channel to the
/// bundle aliased `bundle` using receipt `?4` on the two-surface ledger
/// (`release_channel_advances`).
///
/// The production deployment needs a completed promotion whose production
/// receipt is `?4`. The staging deployment needs its own committed staging
/// receipt `?4`, and qualifies only when it is distinct from the production
/// deployment: a shared deployment serves production consumers, so it keeps
/// the promotion requirement and fails closed on staging-only evidence.
const CHANNEL_ADVANCE_EVIDENCE: &str = "(
      (?5 = bundle.production_deployment_id
       AND EXISTS (SELECT 1 FROM release_promotions promotion
            WHERE promotion.bundle_digest = bundle.bundle_digest
              AND promotion.production_receipt_digest = ?4))
   OR (?5 = bundle.staging_deployment_id
       AND ?5 <> bundle.production_deployment_id
       AND EXISTS (SELECT 1 FROM release_bundle_publications staging
            WHERE staging.bundle_digest = bundle.bundle_digest
              AND staging.environment = 'staging'
              AND staging.deployment_id = ?5
              AND staging.receipt_digest = ?4)))";

/// SQL predicate proving that single-surface deployment `?5` may advance the
/// `edge` channel to the bundle aliased `bundle` using direct receipt `?4` on
/// the direct ledger (`release_direct_channel_advances`).
///
/// Strictly restricted to single-surface bundles (`staging_deployment_id =
/// production_deployment_id`), the `edge` channel, non-`andyl/main`
/// registries, and a committed `release_direct_publications` row for
/// `production/edge`.
const DIRECT_CHANNEL_ADVANCE_EVIDENCE: &str = "(
      ?5 = bundle.production_deployment_id
  AND bundle.staging_deployment_id = bundle.production_deployment_id
  AND ?2 = 'edge'
  AND EXISTS (SELECT 1 FROM registries reg
       WHERE reg.id = bundle.registry_id
         AND reg.slug <> 'andyl/main')
  AND EXISTS (SELECT 1 FROM release_direct_publications direct
       WHERE direct.bundle_digest = bundle.bundle_digest
         AND direct.registry_id = bundle.registry_id
         AND direct.deployment_id = ?5
         AND direct.destination = 'production/edge'
         AND direct.receipt_digest = ?4))";

/// Reports whether `name` is a release channel the Hub may advance.
///
/// A channel name is a kind, `edge`, `candidate`, or `stable`, optionally
/// followed by a per-train suffix:
///
/// ```text
/// ^(edge|candidate|stable)(-[0-9]{4}\.[0-9]{1,2})?$
/// ```
///
/// The suffix must also be a canonical calendar train: a year without a
/// leading zero and a month in `1..=12` without a leading zero. One train
/// therefore has exactly one channel name, so two spellings can never hold
/// independent generation histories.
///
/// # Examples
///
/// ```
/// use aos_hub_db::db::is_release_channel_name;
///
/// assert!(is_release_channel_name("stable"));
/// assert!(is_release_channel_name("stable-2026.3"));
/// assert!(!is_release_channel_name("stable-2026.13"));
/// assert!(!is_release_channel_name("nightly"));
/// ```
#[must_use]
pub fn is_release_channel_name(name: &str) -> bool {
    let (kind, train) = match name.split_once('-') {
        Some((kind, train)) => (kind, Some(train)),
        None => (name, None),
    };
    matches!(kind, "edge" | "candidate" | "stable") && train.is_none_or(is_release_train)
}

/// Accepts a canonical `YYYY.M` or `YYYY.MM` train suffix.
fn is_release_train(train: &str) -> bool {
    let Some((year, month)) = train.split_once('.') else {
        return false;
    };
    let canonical_digits = |digits: &str| {
        !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && !digits.starts_with('0')
    };

    let year_is_valid = year.len() == 4 && canonical_digits(year);
    let month_is_valid = matches!(month.len(), 1 | 2)
        && canonical_digits(month)
        && month.parse::<u8>().is_ok_and(|month| month <= 12);
    year_is_valid && month_is_valid
}

impl Database {
    /// Returns an admitted release bundle.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, persisted-data corruption, or
    /// storage failure.
    pub async fn release_bundle(&self, bundle_digest: &str) -> Result<Option<ReleaseBundleRecord>> {
        validate_key_bytes(bundle_digest, "release bundle digest", 128)?;
        self.backend
            .query_opt(
                "SELECT bundle_digest, registry_id, release_id, manifest_digest,
                    registry_base_commit, staging_deployment_id,
                    production_deployment_id
               FROM release_bundles WHERE bundle_digest = ?1",
                &vals![bundle_digest],
            )
            .await?
            .map(|row| {
                Ok(ReleaseBundleRecord {
                    bundle_digest: row.get(0)?,
                    registry_id: row.get(1)?,
                    release_id: row.get(2)?,
                    manifest_digest: row.get(3)?,
                    registry_base_commit: row.get(4)?,
                    staging_deployment_id: row.get(5)?,
                    production_deployment_id: row.get(6)?,
                })
            })
            .transpose()
    }

    /// Returns one bundle's receipt for an isolated environment.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity or environment, persisted-data
    /// corruption, or storage failure.
    pub async fn release_bundle_publication(
        &self,
        bundle_digest: &str,
        environment: &str,
    ) -> Result<Option<ReleaseBundlePublicationRecord>> {
        validate_key_bytes(bundle_digest, "release bundle digest", 128)?;
        if !matches!(environment, "staging" | "production") {
            bail!("release publication environment is invalid");
        }
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT bundle_digest, registry_id, environment, publication_id,
                    deployment_id, receipt_digest, receipt_json,
                    staging_receipt_digest, committed_at
               FROM release_bundle_publications
              WHERE bundle_digest = ?1 AND environment = ?2",
                &vals![bundle_digest, environment],
            )
            .await?
        {
            return Ok(Some(ReleaseBundlePublicationRecord {
                bundle_digest: row.get(0)?,
                registry_id: row.get(1)?,
                environment: row.get(2)?,
                publication_id: row.get(3)?,
                deployment_id: row.get(4)?,
                receipt_digest: row.get(5)?,
                receipt_json: row.get(6)?,
                staging_receipt_digest: row.get(7)?,
                committed_at: row.get(8)?,
            }));
        }
        if environment != "production" {
            return Ok(None);
        }
        self.backend
            .query_opt(
                "SELECT bundle_digest, registry_id, publication_id,
                    deployment_id, receipt_digest, receipt_json, committed_at
               FROM release_direct_publications
              WHERE bundle_digest = ?1",
                &vals![bundle_digest],
            )
            .await?
            .map(|row| {
                Ok(ReleaseBundlePublicationRecord {
                    bundle_digest: row.get(0)?,
                    registry_id: row.get(1)?,
                    environment: "production".into(),
                    publication_id: row.get(2)?,
                    deployment_id: row.get(3)?,
                    receipt_digest: row.get(4)?,
                    receipt_json: row.get(5)?,
                    staging_receipt_digest: None,
                    committed_at: row.get(6)?,
                })
            })
            .transpose()
    }

    /// Admits an immutable release identity backed by a ready publication.
    ///
    /// Exact retries return successfully. Any reuse of a release or digest for
    /// different content is rejected by the database uniqueness constraints.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, a missing or non-ready backing
    /// publication, mismatched registry commit, conflicting replay, or storage
    /// failure.
    pub async fn admit_release_bundle(
        &self,
        input: &NewReleaseBundle,
        backing_publication_id: &str,
        now: i64,
    ) -> Result<()> {
        validate_bundle(input)?;
        validate_key_bytes(backing_publication_id, "backing publication id", 64)?;
        if self.release_bundle_matches(input).await? {
            return Ok(());
        }

        self.backend
            .checked_batch(&[CheckedStatement::exact(
                format!(
                    "INSERT INTO release_bundles
                       (bundle_digest, registry_id, release_id, manifest_digest,
                        registry_base_commit, staging_deployment_id,
                        production_deployment_id, created_at)
                     SELECT ?1, publication.registry_id, ?3, ?4, ?5, ?6, ?7, ?9
                       FROM registry_publications publication
                      WHERE publication.publication_id = ?8
                        AND publication.registry_id = ?2
                        AND {COMMITTED_PUBLICATION_PREDICATE}
                        AND publication.default_commit = ?5"
                ),
                vals![
                    input.bundle_digest,
                    input.registry_id,
                    input.release_id,
                    input.manifest_digest,
                    input.registry_base_commit,
                    input.staging_deployment_id,
                    input.production_deployment_id,
                    backing_publication_id,
                    now
                ],
                1,
            )])
            .await
    }

    /// Records an exact staging publication.
    ///
    /// # Errors
    ///
    /// Returns an error unless the publication is ready, belongs to the
    /// bundle registry, and uses the pinned staging deployment.
    pub async fn record_release_bundle_publication(
        &self,
        input: &NewReleaseBundlePublication,
        now: i64,
    ) -> Result<()> {
        validate_publication(input)?;
        if self.release_publication_matches(input).await? {
            return Ok(());
        }
        if input.environment != "staging" || input.staging_receipt_digest.is_some() {
            bail!("release publication admission is staging-only");
        }
        let sql = format!(
            "INSERT INTO release_bundle_publications
               (bundle_digest, registry_id, environment, publication_id,
                deployment_id, receipt_digest, receipt_json,
                staging_receipt_digest, committed_at)
             SELECT bundle.bundle_digest, bundle.registry_id, ?3, ?4, ?5, ?6,
                    ?7, ?8, ?9
               FROM release_bundles bundle
               JOIN registry_publications publication
                 ON publication.publication_id = ?4
                AND publication.registry_id = bundle.registry_id
              WHERE bundle.bundle_digest = ?1 AND bundle.registry_id = ?2
                AND {COMMITTED_PUBLICATION_PREDICATE}
                AND ?5 = bundle.staging_deployment_id AND CAST(?8 AS VARCHAR) IS NULL"
        );
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                sql,
                vals![
                    input.bundle_digest,
                    input.registry_id,
                    input.environment,
                    input.publication_id,
                    input.deployment_id,
                    input.receipt_digest,
                    input.receipt_json,
                    input.staging_receipt_digest,
                    now
                ],
                1,
            )])
            .await
    }

    /// Records a direct single-surface `testing`-tier `production/edge` publication.
    ///
    /// Admitted strictly when `destination == "production/edge"`,
    /// `input.environment == "production"`, `input.staging_receipt_digest` is
    /// absent, the bundle belongs to a non-`andyl/main` registry, the bundle
    /// pins a single-surface deployment (`staging_deployment_id ==
    /// production_deployment_id`), no staging/promoted publication exists for
    /// the bundle, and the backing registry publication is committed.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, `andyl/main`, any destination
    /// other than `production/edge`, any two-surface bundle, an uncommitted
    /// backing publication, conflicting replay, or storage failure.
    pub async fn record_release_direct_publication(
        &self,
        input: &NewReleaseBundlePublication,
        destination: &str,
        now: i64,
    ) -> Result<()> {
        validate_publication(input)?;
        if input.environment != "production" || input.staging_receipt_digest.is_some() {
            bail!("direct release publication must target production without a staging receipt");
        }
        if destination != "production/edge" {
            bail!("direct production release publication is restricted to production/edge");
        }
        if self
            .release_direct_publication_matches(input, destination)
            .await?
        {
            return Ok(());
        }
        let sql = format!(
            "INSERT INTO release_direct_publications
               (bundle_digest, registry_id, publication_id, deployment_id,
                destination, receipt_digest, receipt_json, committed_at)
             SELECT bundle.bundle_digest, bundle.registry_id, ?3, ?4, ?5, ?6, ?7, ?8
               FROM release_bundles bundle
               JOIN registries reg
                 ON reg.id = bundle.registry_id
               JOIN registry_publications publication
                 ON publication.publication_id = ?3
                AND publication.registry_id = bundle.registry_id
              WHERE bundle.bundle_digest = ?1
                AND bundle.registry_id = ?2
                AND reg.slug <> 'andyl/main'
                AND bundle.staging_deployment_id = bundle.production_deployment_id
                AND ?4 = bundle.production_deployment_id
                AND ?5 = 'production/edge'
                AND {COMMITTED_PUBLICATION_PREDICATE}
                AND NOT EXISTS (SELECT 1 FROM release_bundle_publications existing
                     WHERE existing.bundle_digest = bundle.bundle_digest)"
        );
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                sql,
                vals![
                    input.bundle_digest,
                    input.registry_id,
                    input.publication_id,
                    input.deployment_id,
                    destination,
                    input.receipt_digest,
                    input.receipt_json,
                    now
                ],
                1,
            )])
            .await
    }

    /// Records qualification of the exact staging receipt.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, a staging receipt not belonging
    /// to the bundle, a conflicting retry, or storage failure.
    pub async fn record_release_qualification(
        &self,
        input: &NewReleaseQualification,
        now: i64,
    ) -> Result<()> {
        validate_qualification(input)?;
        if self.release_qualification_matches(input).await? {
            return Ok(());
        }
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "INSERT INTO release_qualifications
               (bundle_digest, staging_receipt_digest, staging_receipt_json,
                qualification_digest, receipt_json, qualified_at)
             SELECT publication.bundle_digest, publication.receipt_digest,
                    publication.receipt_json, ?3, ?4, ?5
               FROM release_bundle_publications publication
              WHERE publication.bundle_digest = ?1
                AND publication.environment = 'staging'
                AND publication.receipt_digest = ?2",
                vals![
                    input.bundle_digest,
                    input.staging_receipt_digest,
                    input.qualification_digest,
                    input.receipt_json,
                    now
                ],
                1,
            )])
            .await
    }

    /// Imports already-verified staging and qualification evidence.
    ///
    /// Isolated production has no local staging publication. Its service layer
    /// verifies both public envelopes before calling this operation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed evidence, conflicting replay, a missing
    /// bundle, or storage failure.
    pub async fn import_release_qualification(
        &self,
        input: &NewReleaseQualification,
        now: i64,
    ) -> Result<()> {
        validate_qualification(input)?;
        if self.release_qualification_matches(input).await? {
            return Ok(());
        }
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "INSERT INTO release_qualifications
               (bundle_digest, staging_receipt_digest, staging_receipt_json,
                qualification_digest, receipt_json, qualified_at)
             SELECT bundle_digest, ?2, ?3, ?4, ?5, ?6
               FROM release_bundles WHERE bundle_digest = ?1",
                vals![
                    input.bundle_digest,
                    input.staging_receipt_digest,
                    input.staging_receipt_json,
                    input.qualification_digest,
                    input.receipt_json,
                    now
                ],
                1,
            )])
            .await
    }

    /// Records a complete, internally continuous promotion chain.
    ///
    /// # Errors
    ///
    /// Returns an error unless staging, qualification, and production receipts
    /// all belong to the same bundle and name one another exactly.
    pub async fn record_release_promotion(
        &self,
        input: &NewReleasePromotion,
        now: i64,
    ) -> Result<()> {
        validate_promotion(input)?;
        if self.release_promotion_matches(input).await? {
            return Ok(());
        }
        self.backend
            .checked_batch(&[CheckedStatement::exact(
                "INSERT INTO release_promotions
               (bundle_digest, staging_receipt_digest, qualification_digest,
                production_receipt_digest, promoted_at)
             SELECT staging.bundle_digest, staging.receipt_digest,
                    qualification.qualification_digest, production.receipt_digest, ?5
               FROM release_bundle_publications staging
               JOIN release_qualifications qualification
                 ON qualification.bundle_digest = staging.bundle_digest
                AND qualification.staging_receipt_digest = staging.receipt_digest
               JOIN release_bundle_publications production
                 ON production.bundle_digest = staging.bundle_digest
                AND production.environment = 'production'
                AND production.staging_receipt_digest = staging.receipt_digest
              WHERE staging.bundle_digest = ?1 AND staging.environment = 'staging'
                AND staging.receipt_digest = ?2
                AND qualification.qualification_digest = ?3
                AND production.receipt_digest = ?4",
                vals![
                    input.bundle_digest,
                    input.staging_receipt_digest,
                    input.qualification_digest,
                    input.production_receipt_digest,
                    now
                ],
                1,
            )])
            .await
    }

    /// Atomically admits production and its complete promotion chain.
    ///
    /// # Errors
    ///
    /// Returns an error unless the production publication, deployment,
    /// staging receipt, and qualification all match the same bundle exactly.
    pub async fn promote_release_bundle(
        &self,
        publication: &NewReleaseBundlePublication,
        promotion: &NewReleasePromotion,
        now: i64,
    ) -> Result<()> {
        validate_publication(publication)?;
        validate_promotion(promotion)?;
        if publication.environment != "production"
            || publication.bundle_digest != promotion.bundle_digest
            || publication.staging_receipt_digest.as_deref()
                != Some(promotion.staging_receipt_digest.as_str())
        {
            bail!("production publication and promotion do not match");
        }
        if self.release_publication_matches(publication).await?
            && self.release_promotion_matches(promotion).await?
        {
            return Ok(());
        }
        self.backend
            .checked_batch(&[
                CheckedStatement::exact(
                    format!(
                        "INSERT INTO release_bundle_publications
                           (bundle_digest, registry_id, environment, publication_id,
                            deployment_id, receipt_digest, receipt_json,
                            staging_receipt_digest, committed_at)
                         SELECT bundle.bundle_digest, bundle.registry_id, 'production',
                                ?4, ?5, ?6, ?7, ?8, ?9
                           FROM release_bundles bundle
                           JOIN registry_publications publication
                             ON publication.publication_id = ?4
                            AND publication.registry_id = bundle.registry_id
                           JOIN release_qualifications qualification
                             ON qualification.bundle_digest = bundle.bundle_digest
                            AND qualification.staging_receipt_digest = ?8
                            AND qualification.qualification_digest = ?10
                          WHERE bundle.bundle_digest = ?1 AND bundle.registry_id = ?2
                            AND {COMMITTED_PUBLICATION_PREDICATE}
                            AND ?5 = bundle.production_deployment_id"
                    ),
                    vals![
                        publication.bundle_digest,
                        publication.registry_id,
                        publication.environment,
                        publication.publication_id,
                        publication.deployment_id,
                        publication.receipt_digest,
                        publication.receipt_json,
                        publication.staging_receipt_digest,
                        now,
                        promotion.qualification_digest
                    ],
                    1,
                ),
                CheckedStatement::exact(
                    "INSERT INTO release_promotions
                   (bundle_digest, staging_receipt_digest, qualification_digest,
                    production_receipt_digest, promoted_at)
                 SELECT ?1, ?2, ?3, ?4, ?5
                  WHERE EXISTS (SELECT 1 FROM release_bundle_publications production
                    WHERE production.bundle_digest = ?1 AND production.environment = 'production'
                      AND production.receipt_digest = ?4
                      AND production.staging_receipt_digest = ?2)",
                    vals![
                        promotion.bundle_digest,
                        promotion.staging_receipt_digest,
                        promotion.qualification_digest,
                        promotion.production_receipt_digest,
                        now
                    ],
                    1,
                ),
            ])
            .await
    }

    /// Records a strictly advancing timestamp publication.
    ///
    /// # Errors
    ///
    /// Returns an error unless the backing publication is ready and the
    /// timestamp version is exactly one greater than current state (or one for
    /// the first timestamp).
    pub async fn record_release_timestamp_publication(
        &self,
        input: &NewReleaseTimestampPublication,
        now: i64,
    ) -> Result<()> {
        validate_timestamp(input)?;
        if self.release_timestamp_matches(input).await? {
            return Ok(());
        }
        self.backend
            .checked_batch(&[timestamp_publication_admission(input, now)?])
            .await
    }

    /// Advances a release channel with a generation compare-and-swap.
    ///
    /// The operation, the channel frontier, and every partition in the range
    /// are written in one checked batch. Each statement independently proves
    /// that `input.deployment_id` holds the evidence described in the module
    /// documentation, so no partial projection can survive a rejected advance.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, stale generation, a deployment
    /// that is neither of the bundle's pinned deployments, a receipt that is
    /// not this deployment's authorizing evidence (a production receipt without
    /// a completed promotion, or a missing staging commit), release mismatch,
    /// conflicting replay, or storage failure.
    pub async fn advance_release_channel(
        &self,
        input: &NewReleaseChannelOperation,
        now: i64,
    ) -> Result<()> {
        validate_channel(input)?;
        if self.release_channel_operation_matches(input).await? {
            if self.release_channel_projection_matches(input).await? {
                return Ok(());
            }
            bail!("release channel evidence exists but its public projection differs");
        }

        let bundle_row = self
            .backend
            .query_opt(
                "SELECT release_id, registry_base_commit, staging_deployment_id, production_deployment_id
                   FROM release_bundles
                  WHERE registry_id = ?1 AND manifest_digest = ?2",
                &vals![input.registry_id, input.manifest_digest],
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("release bundle absent for channel advance"))?;
        let bundle_release_id: String = bundle_row.get(0)?;
        let bundle_base_commit: String = bundle_row.get(1)?;
        let bundle_staging_deployment: String = bundle_row.get(2)?;
        let bundle_production_deployment: String = bundle_row.get(3)?;
        let direct_edge = bundle_staging_deployment == bundle_production_deployment
            && input.deployment_id == bundle_production_deployment
            && input.channel == "edge";
        let advance_evidence = if direct_edge {
            DIRECT_CHANNEL_ADVANCE_EVIDENCE
        } else {
            CHANNEL_ADVANCE_EVIDENCE
        };
        let advance_table = if direct_edge {
            "release_direct_channel_advances"
        } else {
            "release_channel_advances"
        };
        // Edge advances keep generations strictly contiguous across both
        // ledgers in either direction (standard -> direct and direct ->
        // standard) so a registry never collides generations if it transitions
        // between two-surface and single-surface releases.
        let check_dual_edge_ledger = if direct_edge {
            true
        } else if input.channel == "edge" {
            match self
                .backend
                .query_opt(
                    "SELECT 1 FROM release_direct_channel_advances
                      WHERE registry_id = ?1 AND channel = ?2
                      LIMIT 1",
                    &vals![input.registry_id, input.channel],
                )
                .await
            {
                Ok(_) => true,
                // Legacy pre-v34 isolated compatibility tests replay up to v8
                // without running v34; absence of the v34 table means no direct rows.
                Err(error)
                    if format!("{error:#}")
                        .contains("no such table: release_direct_channel_advances") =>
                {
                    false
                }
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        let max_generation_expr = if check_dual_edge_ledger {
            "CASE
               WHEN COALESCE((SELECT MAX(new_generation) FROM release_channel_advances
                              WHERE registry_id = ?1 AND channel = ?2), 0)
                 >= COALESCE((SELECT MAX(new_generation) FROM release_direct_channel_advances
                              WHERE registry_id = ?1 AND channel = ?2), 0)
               THEN COALESCE((SELECT MAX(new_generation) FROM release_channel_advances
                              WHERE registry_id = ?1 AND channel = ?2), 0)
               ELSE COALESCE((SELECT MAX(new_generation) FROM release_direct_channel_advances
                              WHERE registry_id = ?1 AND channel = ?2), 0)
             END"
        } else {
            "COALESCE((SELECT MAX(new_generation)
               FROM release_channel_advances
              WHERE registry_id = ?1 AND channel = ?2), 0)"
        };
        // `release_bundles.release_id` stores canonical `release-<version>`
        // (or `aos-<version>`), whereas the indexer populates `releases.semver`
        // from the bare Git release tag `<version>`.
        let normalized_bundle_release_id =
            super::queries::normalize_release_semver(&bundle_release_id).to_owned();

        // Enforce monotonic release-version floor on channel advances so an
        // older release cannot roll back a channel frontier.
        let floor_statements = self
            .channel_floor_advance_statements(input.registry_id, &input.channel, &bundle_release_id)
            .await?;

        // Load verified signed container release bindings for this release so
        // `:<version>`, `:<channel>`, and `:latest` (for `stable`) update in
        // the exact same atomic transaction as the channel advance.
        let oci_roots = self
            .verified_release_oci_roots(input.registry_id, &bundle_release_id, &bundle_base_commit)
            .await?;

        // Every statement binds ?1 registry, ?2 channel, ?3 manifest,
        // ?4 authorizing receipt, and ?5 executing deployment so that the
        // shared evidence predicate reads the same parameters everywhere.
        // Lock the owning registry row first so concurrent channel advances
        // and channel creation serialize inside the transaction.
        // Once a registry has ever been indexed (or its index is stale,
        // pending, or failed), fail closed unless a fresh signed index
        // attests the release either directly at `bundle.registry_base_commit`
        // or at its finalized release commit while `last_indexed_commit`
        // matches `bundle.registry_base_commit`.
        let new_generation = input.prior_generation + 1;
        let mut statements = vec![
            CheckedStatement::row_lock(
                "registries",
                "resource_version",
                "id = ?1",
                vals![input.registry_id],
                1,
            ),
            CheckedStatement::exact(
                format!(
                    "INSERT INTO {advance_table}
                       (registry_id, channel, prior_generation, new_generation,
                        first_partition, last_partition, manifest_digest,
                        publication_receipt_digest, operation_digest, receipt_json,
                        committed_at)
                     SELECT bundle.registry_id, ?2, ?6, ?7, ?8, ?9,
                            bundle.manifest_digest, ?4, ?10, ?11, ?12
                       FROM release_bundles bundle
                      WHERE bundle.registry_id = ?1 AND bundle.manifest_digest = ?3
                        AND bundle.release_id = ?13 AND bundle.registry_base_commit = ?14
                        AND {advance_evidence}
                        AND (
                          NOT EXISTS (
                            SELECT 1 FROM registry_index idx
                             WHERE idx.registry_id = ?1
                               AND (idx.state <> 'empty'
                                 OR idx.indexed_at IS NOT NULL
                                 OR idx.last_indexed_commit IS NOT NULL))
                          OR EXISTS (
                                SELECT 1 FROM registry_index idx
                                 WHERE idx.registry_id = ?1
                                   AND idx.state = 'fresh'
                                   AND (EXISTS (
                                          SELECT 1 FROM releases r
                                           WHERE r.registry_id = ?1
                                             AND (r.semver = bundle.release_id OR r.semver = ?15)
                                             AND (r.commit_oid = bundle.registry_base_commit
                                               OR idx.last_indexed_commit = bundle.registry_base_commit))
                                        OR (idx.last_indexed_commit = bundle.registry_base_commit
                                            AND NOT EXISTS (
                                              SELECT 1 FROM releases r
                                               WHERE r.registry_id = ?1)))))
                        AND ?6 = {max_generation_expr}"
                ),
                vals![
                    input.registry_id,
                    input.channel,
                    input.manifest_digest,
                    input.publication_receipt_digest,
                    input.deployment_id,
                    input.prior_generation,
                    new_generation,
                    input.first_partition,
                    input.last_partition,
                    input.operation_digest,
                    input.receipt_json,
                    now,
                    bundle_release_id,
                    bundle_base_commit,
                    normalized_bundle_release_id
                ],
                1,
            ),
        ];
        // A freshly bootstrapped registry (or a new per-train channel) has no
        // row in `channels` until its first authorized channel advance. Ensure
        // the row exists inside the same atomic batch with a collision-free
        // relational id before the checked UPDATE advances its frontier and
        // activates it.
        let next_channel_id = portable_relational_id(uuid::Uuid::new_v4());
        statements.push(CheckedStatement::unchecked(
            format!(
                "INSERT INTO channels (id, registry_id, name, frontier, active)
                 SELECT ?6, bundle.registry_id, ?2, NULL, 0
                   FROM release_bundles bundle
                  WHERE bundle.registry_id = ?1 AND bundle.manifest_digest = ?3
                    AND {advance_evidence}
                 ON CONFLICT(registry_id, name) DO NOTHING"
            ),
            vals![
                input.registry_id,
                input.channel,
                input.manifest_digest,
                input.publication_receipt_digest,
                input.deployment_id,
                next_channel_id
            ],
        ));
        statements.push(CheckedStatement::exact(
            format!(
                "UPDATE channels
                    SET frontier = (SELECT release_id FROM release_bundles
                        WHERE registry_id = ?1 AND manifest_digest = ?3), active = 1
                  WHERE registry_id = ?1 AND name = ?2
                    AND EXISTS (SELECT 1 FROM release_bundles bundle
                       WHERE bundle.registry_id = ?1 AND bundle.manifest_digest = ?3
                         AND {advance_evidence})"
            ),
            vals![
                input.registry_id,
                input.channel,
                input.manifest_digest,
                input.publication_receipt_digest,
                input.deployment_id
            ],
            1,
        ));
        // The preceding `UPDATE channels` already validated `advance_evidence`
        // and locked the `channels` row inside this same transaction. Batch
        // the entire partition range (`0..=255`) into a single multi-row
        // upsert instead of issuing up to 256 sequential statements.
        let expected_buckets = u64::try_from(
            input
                .last_partition
                .checked_sub(input.first_partition)
                .and_then(|span| span.checked_add(1))
                .context("channel partition range overflow")?,
        )
        .context("channel partition count overflow")?;
        let values_sql = (input.first_partition..=input.last_partition)
            .map(|bucket| {
                format!(
                    "((SELECT id FROM channels WHERE registry_id = ?1 AND name = ?2), {bucket}, ?3)"
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        statements.push(CheckedStatement::exact(
            format!(
                "INSERT INTO channel_partitions (channel_id, bucket, release)
                 VALUES {values_sql}
                 ON CONFLICT(channel_id, bucket) DO UPDATE SET release = excluded.release"
            ),
            vals![input.registry_id, input.channel, bundle_release_id],
            expected_buckets,
        ));
        statements.extend(floor_statements);
        statements.extend(self.channel_oci_tag_advance_statements(
            input,
            &bundle_release_id,
            &bundle_base_commit,
            &oci_roots,
            advance_evidence,
            now,
        )?);
        self.backend.checked_batch(&statements).await
    }

    /// Loads verified signed container release roots belonging to the exact
    /// release identified by `(bundle_release_id, bundle_base_commit)` in
    /// `registry_id`.
    async fn verified_release_oci_roots(
        &self,
        registry_id: i64,
        bundle_release_id: &str,
        bundle_base_commit: &str,
    ) -> Result<Vec<VerifiedReleaseOciRoot>> {
        let normalized_bundle_release_id =
            super::queries::normalize_release_semver(bundle_release_id);
        let oci_version_tag = ReleaseId::parse(bundle_release_id)
            .map(|id| id.version().oci_tag().to_string())
            .unwrap_or_else(|_| normalized_bundle_release_id.to_owned());
        let rows = self
            .backend
            .query(
                "SELECT root.repository_id, root.release_tag, root.container_name, root.index_digest
                   FROM oci_release_roots root
                   JOIN releases rel
                     ON rel.id = root.release_id
                    AND rel.registry_id = root.registry_id
                   JOIN oci_repositories repo
                     ON repo.id = root.repository_id
                    AND repo.registry_id = root.registry_id
                  WHERE root.registry_id = ?1
                    AND repo.lifecycle_state = 'active'
                    AND (rel.semver = ?2 OR rel.semver = ?4)
                    AND (rel.commit_oid = ?3
                      OR EXISTS (
                        SELECT 1 FROM registry_index idx
                         WHERE idx.registry_id = root.registry_id
                           AND idx.state = 'fresh'
                           AND idx.last_indexed_commit = ?3))
                    AND root.source_commit = rel.commit_oid
                    AND root.verified_tag_oid = rel.tag_oid
                    AND (root.release_tag = ?2 OR root.release_tag = ?4 OR root.release_tag = ?5)
                  ORDER BY root.repository_id ASC, root.container_name ASC",
                &vals![
                    registry_id,
                    bundle_release_id,
                    bundle_base_commit,
                    normalized_bundle_release_id,
                    oci_version_tag
                ],
            )
            .await?;
        rows.into_iter()
            .map(|row| {
                Ok(VerifiedReleaseOciRoot {
                    repository_id: row.get(0)?,
                    release_tag: row.get(1)?,
                    container_name: row.get(2)?,
                    index_digest: row.get(3)?,
                })
            })
            .collect()
    }

    /// Builds atomic, dialect-portable statements that update verified OCI
    /// release/channel tags (`:<version>`, `:<channel>`, and `:latest` on
    /// `stable`) inside the same transaction as `AdvanceReleaseChannel`.
    fn channel_oci_tag_advance_statements(
        &self,
        input: &NewReleaseChannelOperation,
        bundle_release_id: &str,
        bundle_base_commit: &str,
        oci_roots: &[VerifiedReleaseOciRoot],
        advance_evidence: &str,
        now: i64,
    ) -> Result<Vec<CheckedStatement>> {
        if oci_roots.is_empty() {
            return Ok(Vec::new());
        }

        let normalized_bundle_release_id =
            super::queries::normalize_release_semver(bundle_release_id);
        let canonical_version_tag = ReleaseId::parse(bundle_release_id)
            .map(|id| id.version().oci_tag().to_string())
            .ok();
        let actor_id = format!("release-channel:{}", input.deployment_id);
        let mut statements = vec![
            // Ensure oci_registry_state exists and advance its mutation epoch
            // under the standard GC lock and purge-fence guards so concurrent
            // OCI GC apply or registry purge collection cannot race tag writes.
            CheckedStatement::unchecked(
                "INSERT INTO oci_registry_state
                   (registry_id, mutation_epoch, charged_bytes,
                    charged_objects, updated_at)
                 SELECT ?1, 0, 0, 0, ?2
                  WHERE EXISTS (SELECT 1 FROM registries WHERE id = ?1)
                 ON CONFLICT(registry_id) DO NOTHING",
                vals![input.registry_id, now],
            ),
            CheckedStatement::exact(
                "UPDATE oci_registry_state
                    SET mutation_epoch = mutation_epoch + 1, updated_at = ?2
                  WHERE registry_id = ?1
                    AND NOT EXISTS (SELECT 1 FROM oci_gc_registry_locks registry_lock
                      WHERE registry_lock.registry_id = oci_registry_state.registry_id)
                    AND NOT EXISTS (SELECT 1 FROM oci_registry_purge_fences purge_fence
                      WHERE purge_fence.registry_id = oci_registry_state.registry_id
                        AND purge_fence.state = 'collecting')",
                vals![input.registry_id, now],
                1,
            ),
        ];

        for root in oci_roots {
            let version_tag = canonical_version_tag
                .as_deref()
                .unwrap_or(&root.release_tag);
            let mut targets: Vec<(&str, &str, bool)> = vec![
                (version_tag, "release", true),
                (input.channel.as_str(), "channel", false),
            ];
            if input.channel == "stable" {
                targets.push(("latest", "channel", false));
            }

            for (tag_name, source_kind, immutable_release_tag) in targets {
                let tag_guard = if immutable_release_tag {
                    // Immutable :<version> tags must never silently retarget to
                    // a different digest or hijack an existing manual tag; a
                    // matching release-managed digest is idempotent.
                    "AND NOT EXISTS (SELECT 1 FROM oci_tags current
                       WHERE current.repository_id = oci_repositories.id
                         AND current.name = ?8
                         AND (current.digest <> ?9 OR current.source_kind = 'manual'))"
                } else {
                    // Channel-managed tags (`:<channel>`, `:latest`) may
                    // advance across releases, but must never overwrite a
                    // manual tag.
                    "AND NOT EXISTS (SELECT 1 FROM oci_tags current
                       WHERE current.repository_id = oci_repositories.id
                         AND current.name = ?8
                         AND current.source_kind = 'manual')"
                };
                // Lock the owning repository and verify every precondition
                // atomically without referencing oci_repositories in a FROM
                // subquery (avoiding MySQL ERROR 1093).
                statements.push(CheckedStatement::row_lock(
                    "oci_repositories",
                    "resource_version",
                    format!(
                        "id = ?6
                         AND registry_id = ?1
                         AND lifecycle_state = 'active'
                         AND EXISTS (SELECT 1 FROM release_bundles bundle
                           WHERE bundle.registry_id = ?1 AND bundle.manifest_digest = ?3
                             AND {advance_evidence})
                         AND EXISTS (SELECT 1 FROM oci_release_roots root
                           JOIN releases rel
                             ON rel.id = root.release_id
                            AND rel.registry_id = root.registry_id
                           WHERE root.registry_id = ?1
                             AND root.repository_id = ?6
                             AND root.release_tag = ?7
                             AND root.container_name = ?10
                             AND root.index_digest = ?9
                             AND (rel.semver = ?11 OR rel.semver = ?13)
                             AND (rel.commit_oid = ?12
                               OR EXISTS (
                                 SELECT 1 FROM registry_index idx
                                  WHERE idx.registry_id = root.registry_id
                                    AND idx.state = 'fresh'
                                    AND idx.last_indexed_commit = ?12))
                             AND root.source_commit = rel.commit_oid
                             AND root.verified_tag_oid = rel.tag_oid)
                         AND EXISTS (SELECT 1 FROM oci_repository_objects obj
                           WHERE obj.registry_id = ?1
                             AND obj.repository_id = ?6
                             AND obj.digest = ?9
                             AND obj.object_kind = 'manifest')
                         {tag_guard}"
                    ),
                    vals![
                        input.registry_id,
                        input.channel,
                        input.manifest_digest,
                        input.publication_receipt_digest,
                        input.deployment_id,
                        root.repository_id,
                        root.release_tag,
                        tag_name,
                        root.index_digest,
                        root.container_name,
                        bundle_release_id,
                        bundle_base_commit,
                        normalized_bundle_release_id
                    ],
                    1,
                ));

                let history_id = uuid::Uuid::new_v4().simple().to_string();
                statements.push(CheckedStatement::unchecked(
                    "INSERT INTO oci_tag_history
                       (id, repository_id, registry_id, name, prior_digest,
                        next_digest, source_kind, actor_id, changed_at,
                        tag_resource_version)
                     SELECT ?1, repo.id, repo.registry_id, ?4,
                            current.digest, ?5, ?6, ?7, ?8,
                            (SELECT COUNT(*) + 1 FROM oci_tag_history prior
                              WHERE prior.repository_id = repo.id
                                AND prior.name = ?4)
                       FROM oci_repositories repo
                       LEFT JOIN oci_tags current
                         ON current.repository_id = repo.id AND current.name = ?4
                      WHERE repo.id = ?2 AND repo.registry_id = ?3
                        AND (current.digest IS NULL OR current.digest <> ?5)",
                    vals![
                        history_id,
                        root.repository_id,
                        input.registry_id,
                        tag_name,
                        root.index_digest,
                        source_kind,
                        actor_id,
                        now
                    ],
                ));

                // Only insert or advance oci_tags when the tag is absent or
                // points at a different digest, so re-advancing the same
                // release across channels/rings keeps oci_tags.resource_version
                // synchronized with oci_tag_history.tag_resource_version.
                statements.push(CheckedStatement::unchecked(
                    "INSERT INTO oci_tags
                       (repository_id, registry_id, name, digest, source_kind,
                        resource_version, updated_at, created_at)
                     SELECT repo.id, repo.registry_id, ?3, ?4, ?5, 1, ?6, ?6
                       FROM oci_repositories repo
                       JOIN oci_repository_objects obj
                         ON obj.repository_id = repo.id
                        AND obj.registry_id = repo.registry_id
                        AND obj.digest = ?4
                        AND obj.object_kind = 'manifest'
                      WHERE repo.id = ?1 AND repo.registry_id = ?2
                        AND repo.lifecycle_state = 'active'
                        AND NOT EXISTS (SELECT 1 FROM oci_tags current
                          WHERE current.repository_id = repo.id
                            AND current.name = ?3
                            AND current.digest = ?4
                            AND current.source_kind = ?5)
                     ON CONFLICT(repository_id, name) DO UPDATE SET
                       digest = excluded.digest, source_kind = excluded.source_kind,
                       resource_version = oci_tags.resource_version + 1,
                       updated_at = excluded.updated_at",
                    vals![
                        root.repository_id,
                        input.registry_id,
                        tag_name,
                        root.index_digest,
                        source_kind,
                        now
                    ],
                ));

                // Verify the post-condition row exists with the exact digest
                // and source_kind across SQLite, PostgreSQL, and MySQL.
                statements.push(CheckedStatement::row_lock(
                    "oci_tags",
                    "resource_version",
                    "repository_id = ?1
                     AND registry_id = ?2
                     AND name = ?3
                     AND digest = ?4
                     AND source_kind = ?5",
                    vals![
                        root.repository_id,
                        input.registry_id,
                        tag_name,
                        root.index_digest,
                        source_kind
                    ],
                    1,
                ));
            }

            statements.push(CheckedStatement::unchecked(
                "UPDATE oci_blobs
                    SET unreferenced_since = NULL, updated_at = ?3
                  WHERE registry_id = ?1
                    AND digest = ?2
                    AND lifecycle_state = 'active'",
                vals![input.registry_id, root.index_digest, now],
            ));
        }

        Ok(statements)
    }

    /// Returns a persisted channel operation at one exact new generation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, invalid generation, corrupt
    /// persisted values, or storage failure.
    pub async fn release_channel_operation(
        &self,
        registry_id: i64,
        channel: &str,
        new_generation: i64,
    ) -> Result<Option<ReleaseChannelOperationRecord>> {
        if registry_id <= 0 || new_generation <= 0 || !is_release_channel_name(channel) {
            bail!("release channel operation identity is invalid");
        }
        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT prior_generation, first_partition, last_partition,
                        manifest_digest, publication_receipt_digest,
                        operation_digest, receipt_json
                   FROM release_channel_advances
                  WHERE registry_id = ?1 AND channel = ?2 AND new_generation = ?3",
                &vals![registry_id, channel, new_generation],
            )
            .await?
        {
            return Ok(Some(ReleaseChannelOperationRecord {
                prior_generation: row.get(0)?,
                first_partition: row.get(1)?,
                last_partition: row.get(2)?,
                manifest_digest: row.get(3)?,
                publication_receipt_digest: row.get(4)?,
                operation_digest: row.get(5)?,
                receipt_json: row.get(6)?,
            }));
        }
        if channel != "edge" {
            return Ok(None);
        }
        let direct_row = match self
            .backend
            .query_opt(
                "SELECT prior_generation, first_partition, last_partition,
                        manifest_digest, publication_receipt_digest,
                        operation_digest, receipt_json
                   FROM release_direct_channel_advances
                  WHERE registry_id = ?1 AND channel = ?2 AND new_generation = ?3",
                &vals![registry_id, channel, new_generation],
            )
            .await
        {
            Ok(row) => row,
            // Legacy pre-v34 isolated compatibility tests replay up to v8
            // without running v34; absence of the v34 table means no direct row.
            Err(error)
                if format!("{error:#}")
                    .contains("no such table: release_direct_channel_advances") =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        direct_row
            .map(|row| {
                Ok(ReleaseChannelOperationRecord {
                    prior_generation: row.get(0)?,
                    first_partition: row.get(1)?,
                    last_partition: row.get(2)?,
                    manifest_digest: row.get(3)?,
                    publication_receipt_digest: row.get(4)?,
                    operation_digest: row.get(5)?,
                    receipt_json: row.get(6)?,
                })
            })
            .transpose()
    }

    async fn release_bundle_matches(&self, input: &NewReleaseBundle) -> Result<bool> {
        let row = self
            .backend
            .query_opt(
                "SELECT registry_id, release_id, manifest_digest, registry_base_commit,
                    staging_deployment_id, production_deployment_id
               FROM release_bundles WHERE bundle_digest = ?1",
                &vals![input.bundle_digest],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        Ok(row.get::<i64>(0)? == input.registry_id
            && row.get::<String>(1)? == input.release_id
            && row.get::<String>(2)? == input.manifest_digest
            && row.get::<String>(3)? == input.registry_base_commit
            && row.get::<String>(4)? == input.staging_deployment_id
            && row.get::<String>(5)? == input.production_deployment_id)
    }

    async fn release_publication_matches(
        &self,
        input: &NewReleaseBundlePublication,
    ) -> Result<bool> {
        let row = self
            .backend
            .query_opt(
                "SELECT registry_id, publication_id, deployment_id, receipt_digest,
                    receipt_json, staging_receipt_digest
               FROM release_bundle_publications
              WHERE bundle_digest = ?1 AND environment = ?2",
                &vals![input.bundle_digest, input.environment],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        Ok(row.get::<i64>(0)? == input.registry_id
            && row.get::<String>(1)? == input.publication_id
            && row.get::<String>(2)? == input.deployment_id
            && row.get::<String>(3)? == input.receipt_digest
            && row.get::<String>(4)? == input.receipt_json
            && row.get::<Option<String>>(5)? == input.staging_receipt_digest)
    }

    async fn release_direct_publication_matches(
        &self,
        input: &NewReleaseBundlePublication,
        destination: &str,
    ) -> Result<bool> {
        let row = self
            .backend
            .query_opt(
                "SELECT registry_id, publication_id, deployment_id, destination,
                    receipt_digest, receipt_json
               FROM release_direct_publications
              WHERE bundle_digest = ?1",
                &vals![input.bundle_digest],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        Ok(row.get::<i64>(0)? == input.registry_id
            && row.get::<String>(1)? == input.publication_id
            && row.get::<String>(2)? == input.deployment_id
            && row.get::<String>(3)? == destination
            && row.get::<String>(4)? == input.receipt_digest
            && row.get::<String>(5)? == input.receipt_json)
    }

    async fn release_qualification_matches(&self, input: &NewReleaseQualification) -> Result<bool> {
        row_matches(&*self.backend,
            "SELECT staging_receipt_digest, staging_receipt_json, qualification_digest, receipt_json FROM release_qualifications WHERE bundle_digest = ?1",
            vals![input.bundle_digest],
            [&input.staging_receipt_digest, &input.staging_receipt_json,
                &input.qualification_digest, &input.receipt_json]).await
    }

    async fn release_promotion_matches(&self, input: &NewReleasePromotion) -> Result<bool> {
        row_matches(&*self.backend,
            "SELECT staging_receipt_digest, qualification_digest, production_receipt_digest FROM release_promotions WHERE bundle_digest = ?1",
            vals![input.bundle_digest],
            [&input.staging_receipt_digest, &input.qualification_digest, &input.production_receipt_digest]).await
    }

    pub(super) async fn release_timestamp_matches(
        &self,
        input: &NewReleaseTimestampPublication,
    ) -> Result<bool> {
        let row = self
            .backend
            .query_opt(
                "SELECT snapshot_digest, snapshot_version, timestamp_digest, publication_id
               FROM release_timestamp_publications
              WHERE registry_id = ?1 AND timestamp_version = ?2",
                &vals![input.registry_id, input.timestamp_version],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        Ok(row.get::<String>(0)? == input.snapshot_digest
            && row.get::<i64>(1)? == input.snapshot_version
            && row.get::<String>(2)? == input.timestamp_digest
            && row.get::<String>(3)? == input.publication_id)
    }

    async fn release_channel_operation_matches(
        &self,
        input: &NewReleaseChannelOperation,
    ) -> Result<bool> {
        let generation = input.prior_generation + 1;
        let Some(existing) = self
            .release_channel_operation(input.registry_id, &input.channel, generation)
            .await?
        else {
            return Ok(false);
        };
        Ok(existing.prior_generation == input.prior_generation
            && existing.first_partition == input.first_partition
            && existing.last_partition == input.last_partition
            && existing.manifest_digest == input.manifest_digest
            && existing.publication_receipt_digest == input.publication_receipt_digest
            && existing.operation_digest == input.operation_digest
            && existing.receipt_json == input.receipt_json)
    }

    /// Checks that persisted channel evidence still matches public partitions.
    ///
    /// # Errors
    ///
    /// Returns an error when persisted values are corrupt or storage fails.
    pub async fn release_channel_projection_matches(
        &self,
        input: &NewReleaseChannelOperation,
    ) -> Result<bool> {
        let expected = input.last_partition - input.first_partition + 1;
        let row = self
            .backend
            .query_opt(
                "SELECT channel.frontier, COUNT(partition.bucket), bundle.registry_base_commit
                   FROM channels channel
                   JOIN release_bundles bundle
                     ON bundle.registry_id = channel.registry_id
                    AND bundle.manifest_digest = ?3
                   LEFT JOIN channel_partitions partition
                     ON partition.channel_id = channel.id
                    AND partition.bucket BETWEEN ?4 AND ?5
                    AND partition.release = bundle.release_id
                  WHERE channel.registry_id = ?1 AND channel.name = ?2
                    AND channel.active = 1
                  GROUP BY channel.id, channel.frontier, bundle.release_id, bundle.registry_base_commit
                 HAVING channel.frontier = bundle.release_id",
                &vals![
                    input.registry_id,
                    input.channel,
                    input.manifest_digest,
                    input.first_partition,
                    input.last_partition
                ],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        if row.get::<i64>(1)? != expected {
            return Ok(false);
        }

        let bundle_release_id: String = row.get(0)?;
        let bundle_base_commit: String = row.get(2)?;
        let oci_roots = self
            .verified_release_oci_roots(input.registry_id, &bundle_release_id, &bundle_base_commit)
            .await?;
        let canonical_version_tag = ReleaseId::parse(&bundle_release_id)
            .map(|id| id.version().oci_tag().to_string())
            .ok();
        for root in &oci_roots {
            let version_tag = canonical_version_tag
                .as_deref()
                .unwrap_or(&root.release_tag);
            let mut expected_tags = vec![
                (version_tag, "release"),
                (input.channel.as_str(), "channel"),
            ];
            if input.channel == "stable" {
                expected_tags.push(("latest", "channel"));
            }
            for (tag_name, source_kind) in expected_tags {
                let matched = self
                    .backend
                    .query_opt(
                        "SELECT 1 FROM oci_tags
                          WHERE repository_id = ?1
                            AND registry_id = ?2
                            AND name = ?3
                            AND digest = ?4
                            AND source_kind = ?5",
                        &vals![
                            root.repository_id,
                            input.registry_id,
                            tag_name,
                            root.index_digest,
                            source_kind
                        ],
                    )
                    .await?;
                if matched.is_none() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Verified signed OCI release root bound to a release bundle for atomic
/// channel-advance tag promotion.
struct VerifiedReleaseOciRoot {
    repository_id: i64,
    release_tag: String,
    container_name: String,
    index_digest: String,
}

#[cfg(feature = "test-fixtures")]
impl Database {
    /// Seeds a verified signed OCI release root for integration tests exercising
    /// atomic channel-advance OCI tag promotion.
    ///
    /// # Errors
    ///
    /// Returns an error if the indexed release is absent or database writes fail.
    pub async fn seed_verified_oci_release_root_for_test(
        &self,
        registry_id: i64,
        release_tag: &str,
        commit_oid: &str,
        tag_oid: &str,
        repository_name: &str,
        index_digest: &str,
    ) -> Result<i64> {
        let rel_row = self
            .backend
            .query_opt(
                "SELECT id FROM releases WHERE registry_id = ?1 AND semver = ?2",
                &vals![registry_id, release_tag],
            )
            .await?
            .context("indexed release row absent")?;
        let release_row_id: i64 = rel_row.get(0)?;

        let repo_id = portable_relational_id(uuid::Uuid::new_v4());
        self.backend
            .execute(
                "INSERT INTO oci_repositories
                   (id, registry_id, name, lifecycle_state, resource_version, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'active', 1, 10, 10)
                 ON CONFLICT(registry_id, name) DO NOTHING",
                &vals![repo_id, registry_id, repository_name],
            )
            .await?;
        let actual_repo_id: i64 = self
            .backend
            .query_opt(
                "SELECT id FROM oci_repositories WHERE registry_id = ?1 AND name = ?2",
                &vals![registry_id, repository_name],
            )
            .await?
            .context("oci repository absent")?
            .get(0)?;

        let surface_object_id = portable_relational_id(uuid::Uuid::new_v4());
        let raw_hex = index_digest.strip_prefix("sha256:").unwrap_or(index_digest);
        let partition_key = &raw_hex[..32];
        self.backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key, content_hash, size,
                    lifecycle_state, resource_version, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'immutable', ?4, ?5, 512, 'active', 1, 10, 10)
                 ON CONFLICT(registry_id, object_key) DO NOTHING",
                &vals![
                    surface_object_id,
                    registry_id,
                    format!("oci/blobs/sha256/{raw_hex}"),
                    partition_key,
                    raw_hex
                ],
            )
            .await?;
        let actual_surface_object_id: i64 = self
            .backend
            .query_opt(
                "SELECT id FROM surface_objects WHERE registry_id = ?1 AND object_key = ?2",
                &vals![registry_id, format!("oci/blobs/sha256/{raw_hex}")],
            )
            .await?
            .context("surface object absent")?
            .get(0)?;

        self.backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, 512, 'application/vnd.oci.image.index.v1+json', ?3,
                         512, 'active', 10, 10)
                 ON CONFLICT(registry_id, digest) DO NOTHING",
                &vals![registry_id, index_digest, actual_surface_object_id],
            )
            .await?;
        self.backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, linked_at, media_type)
                 VALUES (?1, ?2, ?3, 'manifest', 10, 'application/vnd.oci.image.index.v1+json')
                 ON CONFLICT(repository_id, digest) DO NOTHING",
                &vals![actual_repo_id, registry_id, index_digest],
            )
            .await?;
        self.backend
            .execute(
                "INSERT INTO oci_release_roots
                   (registry_id, release_id, release_tag, repository_id, container_name,
                    index_digest, source_commit, verified_tag_oid, catalog_digest, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 10)",
                &vals![
                    registry_id,
                    release_row_id,
                    release_tag,
                    actual_repo_id,
                    repository_name,
                    index_digest,
                    commit_oid,
                    tag_oid,
                    "e".repeat(64)
                ],
            )
            .await?;
        Ok(actual_repo_id)
    }

    /// Reads one `(digest, source_kind)` pair from `oci_tags` for integration tests.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn oci_tag_digest_and_source_for_test(
        &self,
        repository_id: i64,
        name: &str,
    ) -> Result<Option<(String, String)>> {
        self.backend
            .query_opt(
                "SELECT digest, source_kind FROM oci_tags
                  WHERE repository_id = ?1 AND name = ?2",
                &vals![repository_id, name],
            )
            .await?
            .map(|row| Ok((row.get(0)?, row.get(1)?)))
            .transpose()
    }
}

async fn row_matches<const N: usize>(
    backend: &dyn crate::backend::Backend,
    sql: &str,
    params: Vec<crate::value::Value>,
    expected: [&String; N],
) -> Result<bool> {
    let Some(row) = backend.query_opt(sql, &params).await? else {
        return Ok(false);
    };
    for (index, value) in expected.into_iter().enumerate() {
        if row
            .get::<String>(index)
            .context("reading release continuity row")?
            != *value
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn validate_bundle(input: &NewReleaseBundle) -> Result<()> {
    if input.registry_id <= 0 {
        bail!("release bundle registry is invalid");
    }
    validate_key_bytes(&input.bundle_digest, "release bundle digest", 128)?;
    validate_key_bytes(&input.release_id, "release id", 128)?;
    validate_key_bytes(&input.manifest_digest, "release manifest digest", 128)?;
    validate_key_bytes(
        &input.registry_base_commit,
        "release registry base commit",
        128,
    )?;
    validate_key_bytes(&input.staging_deployment_id, "staging deployment id", 128)?;
    validate_key_bytes(
        &input.production_deployment_id,
        "production deployment id",
        128,
    )
}

fn validate_publication(input: &NewReleaseBundlePublication) -> Result<()> {
    if input.registry_id <= 0 || input.receipt_json.is_empty() {
        bail!("release publication is invalid");
    }
    validate_key_bytes(&input.bundle_digest, "release bundle digest", 128)?;
    validate_key_bytes(&input.publication_id, "publication id", 64)?;
    validate_key_bytes(&input.deployment_id, "deployment id", 128)?;
    validate_key_bytes(&input.receipt_digest, "publication receipt digest", 128)?;
    if let Some(digest) = input.staging_receipt_digest.as_deref() {
        validate_key_bytes(digest, "staging receipt digest", 128)?;
    }
    Ok(())
}

fn validate_qualification(input: &NewReleaseQualification) -> Result<()> {
    if input.staging_receipt_json.is_empty() || input.receipt_json.is_empty() {
        bail!("release qualification receipt is empty");
    }
    validate_key_bytes(&input.bundle_digest, "release bundle digest", 128)?;
    validate_key_bytes(&input.staging_receipt_digest, "staging receipt digest", 128)?;
    validate_key_bytes(&input.qualification_digest, "qualification digest", 128)
}

fn validate_promotion(input: &NewReleasePromotion) -> Result<()> {
    validate_key_bytes(&input.bundle_digest, "release bundle digest", 128)?;
    validate_key_bytes(&input.staging_receipt_digest, "staging receipt digest", 128)?;
    validate_key_bytes(&input.qualification_digest, "qualification digest", 128)?;
    validate_key_bytes(
        &input.production_receipt_digest,
        "production receipt digest",
        128,
    )
}

fn validate_timestamp(input: &NewReleaseTimestampPublication) -> Result<()> {
    if input.registry_id <= 0 || input.snapshot_version <= 0 || input.timestamp_version <= 0 {
        bail!("release timestamp publication is invalid");
    }
    Sha256Digest::parse(&input.snapshot_digest)?;
    Sha256Digest::parse(&input.timestamp_digest)?;
    validate_key_bytes(&input.publication_id, "publication id", 64)?;
    if input.timestamp_path != "tuf/timestamp.json"
        || input.snapshot_path != format!("tuf/{}.snapshot.json", input.snapshot_version)
    {
        bail!("release timestamp publication paths are not canonical");
    }
    Ok(())
}

fn validate_channel(input: &NewReleaseChannelOperation) -> Result<()> {
    if input.registry_id <= 0
        || input.prior_generation < 0
        || input.first_partition < 0
        || input.first_partition > input.last_partition
        || input.last_partition > 255
        || input.receipt_json.is_empty()
    {
        bail!("release channel operation is invalid");
    }
    if !is_release_channel_name(&input.channel) {
        bail!("release channel is invalid");
    }
    validate_key_bytes(&input.deployment_id, "deployment id", 128)?;
    validate_key_bytes(&input.manifest_digest, "release manifest digest", 128)?;
    validate_key_bytes(
        &input.publication_receipt_digest,
        "publication receipt digest",
        128,
    )?;
    validate_key_bytes(&input.operation_digest, "channel operation digest", 128)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::db::NewRegistryPublication;
    use crate::db::RegistryPublicationRecord;

    async fn ready_publication(
        db: &Database,
        registry_id: i64,
        publication_id: &str,
        generation: &str,
        manifest_digest: char,
        commit: &str,
    ) -> RegistryPublicationRecord {
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: publication_id.into(),
            registry_id,
            generation: generation.into(),
            manifest_digest: manifest_digest.to_string().repeat(64),
            refs_digest: "f".repeat(64),
            default_commit: Some(commit.into()),
            parent_publication_id: None,
        })
        .await
        .unwrap();
        db.backend
            .execute(
                "UPDATE registry_publications SET state = 'ready', completed_at = ?2
                 WHERE publication_id = ?1",
                &vals![publication_id, 10_i64],
            )
            .await
            .unwrap();
        db.registry_publication(publication_id)
            .await
            .unwrap()
            .unwrap()
    }

    async fn attach_timestamp_objects(
        db: &Database,
        registry_id: i64,
        publication_id: &str,
        snapshot_version: i64,
        snapshot_hash: &str,
        timestamp_hash: &str,
    ) {
        let snapshot_path = format!("tuf/{snapshot_version}.snapshot.json");
        db.backend
            .execute(
                "INSERT INTO surface_objects
                 (registry_id, object_key, object_kind, partition_key,
                  content_hash, size, created_at, updated_at)
                 VALUES (?1, ?2, 'immutable', ?3, ?4, 10, 1, 1)",
                &vals![registry_id, snapshot_path, vec![7_u8; 32], snapshot_hash],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO surface_objects
                 (registry_id, object_key, object_kind, content_hash, size,
                  mutable_publication_id, created_at, updated_at)
                 VALUES (?1, 'tuf/timestamp.json', 'mutable_pointer', ?2, 10,
                         ?3, 1, 1)
                 ON CONFLICT(registry_id, object_key) DO UPDATE SET
                   content_hash = excluded.content_hash,
                   mutable_publication_id = excluded.mutable_publication_id,
                   updated_at = excluded.updated_at",
                &vals![registry_id, timestamp_hash, publication_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO registry_publication_objects
                 (publication_id, registry_id, surface_object_id, object_kind,
                  expected_hash, expected_size)
                 SELECT ?1, ?2, id, object_kind, content_hash, size
                   FROM surface_objects
                  WHERE registry_id = ?2
                    AND object_key IN (?3, 'tuf/timestamp.json')",
                &vals![publication_id, registry_id, snapshot_path],
            )
            .await
            .unwrap();
    }

    fn bundle(registry_id: i64) -> NewReleaseBundle {
        NewReleaseBundle {
            bundle_digest: "a".repeat(64),
            registry_id,
            release_id: "2026.03.0".into(),
            manifest_digest: "b".repeat(64),
            registry_base_commit: "c".repeat(64),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        }
    }

    #[tokio::test]
    async fn exact_release_chain_is_idempotent_and_channel_is_cas() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("release-chain", &[], false)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "release-source",
            "source-generation",
            '1',
            &"c".repeat(64),
        )
        .await;
        let bundle = bundle(registry_id);
        db.admit_release_bundle(&bundle, "release-source", 11)
            .await
            .unwrap();
        db.admit_release_bundle(&bundle, "release-source", 11)
            .await
            .unwrap();

        ready_publication(
            &db,
            registry_id,
            "release-staging",
            "staging-generation",
            '2',
            &"d".repeat(64),
        )
        .await;
        let staging = NewReleaseBundlePublication {
            bundle_digest: bundle.bundle_digest.clone(),
            registry_id,
            environment: "staging".into(),
            publication_id: "release-staging".into(),
            deployment_id: "staging-deployment".into(),
            receipt_digest: "3".repeat(64),
            receipt_json: "{\"environment\":\"staging\"}".into(),
            staging_receipt_digest: None,
        };
        db.record_release_bundle_publication(&staging, 12)
            .await
            .unwrap();
        db.record_release_bundle_publication(&staging, 12)
            .await
            .unwrap();

        let qualification = NewReleaseQualification {
            bundle_digest: bundle.bundle_digest.clone(),
            staging_receipt_digest: "3".repeat(64),
            staging_receipt_json: "{\"environment\":\"staging\"}".into(),
            qualification_digest: "4".repeat(64),
            receipt_json: "{\"qualified\":true}".into(),
        };
        db.record_release_qualification(&qualification, 13)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "release-production",
            "production-generation",
            '5',
            &"e".repeat(64),
        )
        .await;
        let production = NewReleaseBundlePublication {
            bundle_digest: bundle.bundle_digest.clone(),
            registry_id,
            environment: "production".into(),
            publication_id: "release-production".into(),
            deployment_id: "production-deployment".into(),
            receipt_digest: "6".repeat(64),
            receipt_json: "{\"environment\":\"production\"}".into(),
            staging_receipt_digest: Some("3".repeat(64)),
        };
        let promotion = NewReleasePromotion {
            bundle_digest: bundle.bundle_digest.clone(),
            staging_receipt_digest: "3".repeat(64),
            qualification_digest: "4".repeat(64),
            production_receipt_digest: "6".repeat(64),
        };
        db.promote_release_bundle(&production, &promotion, 15)
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO channels (id, registry_id, name, frontier, active)
                 VALUES (?1, ?2, ?3, NULL, 1)",
                &vals![1_i64, registry_id, "edge"],
            )
            .await
            .unwrap();

        let edge = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "production-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 31,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "6".repeat(64),
            operation_digest: "7".repeat(64),
            receipt_json: "{\"generation\":1}".into(),
        };
        db.advance_release_channel(&edge, 16).await.unwrap();
        db.advance_release_channel(&edge, 16).await.unwrap();
        let channels = db.list_channels(registry_id).await.unwrap();
        let channel = channels
            .iter()
            .find(|channel| channel.name == "edge")
            .unwrap();
        assert_eq!(channel.frontier.as_deref(), Some("2026.03.0"));
        assert!(
            channel.partitions[..32]
                .iter()
                .all(|release| release.as_deref() == Some("2026.03.0"))
        );
        assert!(channel.partitions[32..].iter().all(Option::is_none));
        let mut stale = edge.clone();
        stale.operation_digest = "8".repeat(64);
        assert!(db.advance_release_channel(&stale, 17).await.is_err());
        db.backend
            .execute(
                "DELETE FROM channel_partitions WHERE channel_id = ?1 AND bucket = ?2",
                &vals![1_i64, 0_i64],
            )
            .await
            .unwrap();
        assert!(db.advance_release_channel(&edge, 18).await.is_err());
    }

    #[tokio::test]
    async fn isolated_production_imports_evidence_without_a_staging_row() {
        let staging_db = Database::open_in_memory().await.unwrap();
        let staging_registry_id = staging_db
            .register_registry("isolated-release", &[], false)
            .await
            .unwrap();
        ready_publication(
            &staging_db,
            staging_registry_id,
            "staging-source",
            "staging-source-generation",
            '1',
            &"c".repeat(64),
        )
        .await;
        let staging_bundle = bundle(staging_registry_id);
        staging_db
            .admit_release_bundle(&staging_bundle, "staging-source", 11)
            .await
            .unwrap();
        ready_publication(
            &staging_db,
            staging_registry_id,
            "staging-publication",
            "staging-publication-generation",
            '2',
            &"d".repeat(64),
        )
        .await;
        staging_db
            .record_release_bundle_publication(
                &NewReleaseBundlePublication {
                    bundle_digest: staging_bundle.bundle_digest.clone(),
                    registry_id: staging_registry_id,
                    environment: "staging".into(),
                    publication_id: "staging-publication".into(),
                    deployment_id: "staging-deployment".into(),
                    receipt_digest: "3".repeat(64),
                    receipt_json: "{\"signed\":\"staging\"}".into(),
                    staging_receipt_digest: None,
                },
                12,
            )
            .await
            .unwrap();
        let qualification = NewReleaseQualification {
            bundle_digest: staging_bundle.bundle_digest.clone(),
            staging_receipt_digest: "3".repeat(64),
            staging_receipt_json: "{\"signed\":\"staging\"}".into(),
            qualification_digest: "4".repeat(64),
            receipt_json: "{\"signed\":\"qualification\"}".into(),
        };
        staging_db
            .record_release_qualification(&qualification, 13)
            .await
            .unwrap();

        let production_db = Database::open_in_memory().await.unwrap();
        let production_registry_id = production_db
            .register_registry("isolated-release", &[], false)
            .await
            .unwrap();
        ready_publication(
            &production_db,
            production_registry_id,
            "production-source",
            "production-source-generation",
            '1',
            &"c".repeat(64),
        )
        .await;
        let production_bundle = bundle(production_registry_id);
        production_db
            .admit_release_bundle(&production_bundle, "production-source", 14)
            .await
            .unwrap();
        production_db
            .import_release_qualification(&qualification, 15)
            .await
            .unwrap();
        assert!(
            production_db
                .release_bundle_publication(&production_bundle.bundle_digest, "staging")
                .await
                .unwrap()
                .is_none()
        );
        ready_publication(
            &production_db,
            production_registry_id,
            "production-publication",
            "production-publication-generation",
            '5',
            &"e".repeat(64),
        )
        .await;
        let publication = NewReleaseBundlePublication {
            bundle_digest: production_bundle.bundle_digest.clone(),
            registry_id: production_registry_id,
            environment: "production".into(),
            publication_id: "production-publication".into(),
            deployment_id: "production-deployment".into(),
            receipt_digest: "6".repeat(64),
            receipt_json: "{\"signed\":\"production\"}".into(),
            staging_receipt_digest: Some("3".repeat(64)),
        };
        let mut discontinuous = NewReleasePromotion {
            bundle_digest: production_bundle.bundle_digest.clone(),
            staging_receipt_digest: "8".repeat(64),
            qualification_digest: "4".repeat(64),
            production_receipt_digest: "6".repeat(64),
        };
        assert!(
            production_db
                .promote_release_bundle(&publication, &discontinuous, 16)
                .await
                .is_err()
        );
        assert!(
            production_db
                .release_bundle_publication(&production_bundle.bundle_digest, "production")
                .await
                .unwrap()
                .is_none()
        );

        discontinuous.staging_receipt_digest = "3".repeat(64);
        production_db
            .promote_release_bundle(&publication, &discontinuous, 17)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn release_chain_rejects_wrong_deployment_and_discontinuous_promotion() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("release-reject", &[], false)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "reject-source",
            "reject-source-generation",
            '1',
            &"c".repeat(64),
        )
        .await;
        let bundle = bundle(registry_id);
        db.admit_release_bundle(&bundle, "reject-source", 11)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "reject-staging",
            "reject-staging-generation",
            '2',
            &"d".repeat(64),
        )
        .await;
        let wrong = NewReleaseBundlePublication {
            bundle_digest: bundle.bundle_digest.clone(),
            registry_id,
            environment: "staging".into(),
            publication_id: "reject-staging".into(),
            deployment_id: "production-deployment".into(),
            receipt_digest: "3".repeat(64),
            receipt_json: "{}".into(),
            staging_receipt_digest: None,
        };
        assert!(
            db.record_release_bundle_publication(&wrong, 12)
                .await
                .is_err()
        );
        let promotion = NewReleasePromotion {
            bundle_digest: bundle.bundle_digest,
            staging_receipt_digest: "3".repeat(64),
            qualification_digest: "4".repeat(64),
            production_receipt_digest: "5".repeat(64),
        };
        assert!(db.record_release_promotion(&promotion, 13).await.is_err());
    }

    #[tokio::test]
    async fn timestamp_versions_advance_exactly_once() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("release-timestamp", &[], false)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "timestamp-one",
            "timestamp-generation-one",
            '1',
            &"c".repeat(64),
        )
        .await;
        attach_timestamp_objects(
            &db,
            registry_id,
            "timestamp-one",
            1,
            &"2".repeat(64),
            &"3".repeat(64),
        )
        .await;
        // PUB-R1: Uncommitted (`preparing`, `writing_pointers`) and `failed`
        // publications must never consume a monotonic timestamp version.
        let first = NewReleaseTimestampPublication {
            registry_id,
            snapshot_digest: format!("sha256:{}", "2".repeat(64)),
            snapshot_version: 1,
            timestamp_version: 1,
            timestamp_digest: format!("sha256:{}", "3".repeat(64)),
            publication_id: "timestamp-one".into(),
            timestamp_path: "tuf/timestamp.json".into(),
            snapshot_path: "tuf/1.snapshot.json".into(),
        };
        for state in ["preparing", "writing_pointers"] {
            db.backend
                .execute(
                    "UPDATE registry_publications
                        SET state = ?1, completed_at = NULL
                      WHERE publication_id = 'timestamp-one'",
                    &vals![state],
                )
                .await
                .unwrap();
            assert!(
                db.record_release_timestamp_publication(&first, 11)
                    .await
                    .is_err(),
                "uncommitted publication in state {state} must not record timestamp"
            );
        }
        db.backend
            .execute(
                "UPDATE registry_publications
                    SET state = 'failed', completed_at = 10
                  WHERE publication_id = 'timestamp-one'",
                &[],
            )
            .await
            .unwrap();
        assert!(
            db.record_release_timestamp_publication(&first, 11)
                .await
                .is_err(),
            "failed publication must not record timestamp"
        );
        db.backend
            .execute(
                "UPDATE registry_publications
                    SET state = 'ready', completed_at = 10
                  WHERE publication_id = 'timestamp-one'",
                &[],
            )
            .await
            .unwrap();
        db.record_release_timestamp_publication(&first, 11)
            .await
            .unwrap();
        db.record_release_timestamp_publication(&first, 11)
            .await
            .unwrap();
        let wrong_bytes = NewReleaseTimestampPublication {
            timestamp_version: 2,
            timestamp_digest: format!("sha256:{}", "4".repeat(64)),
            ..first.clone()
        };
        assert!(
            db.record_release_timestamp_publication(&wrong_bytes, 12)
                .await
                .is_err()
        );
        ready_publication(
            &db,
            registry_id,
            "timestamp-three",
            "timestamp-generation-three",
            '4',
            &"d".repeat(64),
        )
        .await;
        attach_timestamp_objects(
            &db,
            registry_id,
            "timestamp-three",
            2,
            &"5".repeat(64),
            &"6".repeat(64),
        )
        .await;
        let skipped = NewReleaseTimestampPublication {
            registry_id,
            snapshot_digest: format!("sha256:{}", "5".repeat(64)),
            snapshot_version: 2,
            timestamp_version: 3,
            timestamp_digest: format!("sha256:{}", "6".repeat(64)),
            publication_id: "timestamp-three".into(),
            timestamp_path: "tuf/timestamp.json".into(),
            snapshot_path: "tuf/2.snapshot.json".into(),
        };
        assert!(
            db.record_release_timestamp_publication(&skipped, 12)
                .await
                .is_err()
        );
    }

    const STAGING_RECEIPT: char = '3';
    const PRODUCTION_RECEIPT: char = '6';

    /// Admits the fixture bundle into a new registry named `slug`.
    async fn admitted_bundle(db: &Database, slug: &str) -> NewReleaseBundle {
        let registry_id = db.register_registry(slug, &[], false).await.unwrap();
        ready_publication(
            db,
            registry_id,
            &format!("{slug}-source"),
            &format!("{slug}-source-generation"),
            '1',
            &"c".repeat(64),
        )
        .await;
        let bundle = bundle(registry_id);
        db.admit_release_bundle(&bundle, &format!("{slug}-source"), 11)
            .await
            .unwrap();
        bundle
    }

    /// Commits the bundle's staging publication with the fixture receipt.
    async fn commit_staging(db: &Database, bundle: &NewReleaseBundle, slug: &str) {
        ready_publication(
            db,
            bundle.registry_id,
            &format!("{slug}-staging"),
            &format!("{slug}-staging-generation"),
            '2',
            &"d".repeat(64),
        )
        .await;
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id: bundle.registry_id,
                environment: "staging".into(),
                publication_id: format!("{slug}-staging"),
                deployment_id: bundle.staging_deployment_id.clone(),
                receipt_digest: STAGING_RECEIPT.to_string().repeat(64),
                receipt_json: "{\"environment\":\"staging\"}".into(),
                staging_receipt_digest: None,
            },
            12,
        )
        .await
        .unwrap();
    }

    /// Qualifies the staged bundle and promotes it with the fixture receipt.
    async fn promote(db: &Database, bundle: &NewReleaseBundle, slug: &str) {
        db.record_release_qualification(
            &NewReleaseQualification {
                bundle_digest: bundle.bundle_digest.clone(),
                staging_receipt_digest: STAGING_RECEIPT.to_string().repeat(64),
                staging_receipt_json: "{\"environment\":\"staging\"}".into(),
                qualification_digest: "4".repeat(64),
                receipt_json: "{\"qualified\":true}".into(),
            },
            13,
        )
        .await
        .unwrap();
        ready_publication(
            db,
            bundle.registry_id,
            &format!("{slug}-production"),
            &format!("{slug}-production-generation"),
            '5',
            &"e".repeat(64),
        )
        .await;
        db.promote_release_bundle(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id: bundle.registry_id,
                environment: "production".into(),
                publication_id: format!("{slug}-production"),
                deployment_id: bundle.production_deployment_id.clone(),
                receipt_digest: PRODUCTION_RECEIPT.to_string().repeat(64),
                receipt_json: "{\"environment\":\"production\"}".into(),
                staging_receipt_digest: Some(STAGING_RECEIPT.to_string().repeat(64)),
            },
            &NewReleasePromotion {
                bundle_digest: bundle.bundle_digest.clone(),
                staging_receipt_digest: STAGING_RECEIPT.to_string().repeat(64),
                qualification_digest: "4".repeat(64),
                production_receipt_digest: PRODUCTION_RECEIPT.to_string().repeat(64),
            },
            15,
        )
        .await
        .unwrap();
    }

    async fn create_channel(db: &Database, registry_id: i64, channel_id: i64, name: &str) {
        db.backend
            .execute(
                "INSERT INTO channels (id, registry_id, name, frontier, active)
                 VALUES (?1, ?2, ?3, NULL, 1)",
                &vals![channel_id, registry_id, name],
            )
            .await
            .unwrap();
    }

    fn advance(
        bundle: &NewReleaseBundle,
        deployment_id: &str,
        channel: &str,
        receipt: char,
    ) -> NewReleaseChannelOperation {
        NewReleaseChannelOperation {
            registry_id: bundle.registry_id,
            deployment_id: deployment_id.into(),
            channel: channel.into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: receipt.to_string().repeat(64),
            operation_digest: format!("{deployment_id}-{channel}-{receipt}"),
            receipt_json: format!("{{\"channel\":\"{channel}\"}}"),
        }
    }

    async fn frontier(db: &Database, registry_id: i64, name: &str) -> Option<String> {
        db.list_channels(registry_id)
            .await
            .unwrap()
            .into_iter()
            .find(|channel| channel.name == name)
            .and_then(|channel| channel.frontier)
    }

    #[test]
    fn release_channel_names_follow_kind_and_train_syntax() {
        for accepted in [
            "edge",
            "candidate",
            "stable",
            "stable-2026.3",
            "stable-2026.12",
            "candidate-2026.10",
            "edge-2027.1",
        ] {
            assert!(is_release_channel_name(accepted), "rejected {accepted}");
        }

        for rejected in [
            "",
            "nightly",
            "Stable",
            "stable-",
            "stable-2026",
            "stable-2026.",
            "stable-2026.0",
            "stable-2026.03",
            "stable-2026.13",
            "stable-02026.3",
            "stable-0999.3",
            "stable-2026.3-rc",
            "stable-2026.3.1",
            "stable_2026.3",
            "nightly-2026.3",
            "stable-２０２６.3",
        ] {
            assert!(!is_release_channel_name(rejected), "accepted {rejected}");
        }
    }

    #[tokio::test]
    async fn staging_deployment_advances_after_its_staging_commit() {
        let db = Database::open_in_memory().await.unwrap();
        let bundle = admitted_bundle(&db, "staging-advance").await;
        create_channel(&db, bundle.registry_id, 1, "edge").await;
        let staged = advance(&bundle, "staging-deployment", "edge", STAGING_RECEIPT);

        assert!(
            db.advance_release_channel(&staged, 13).await.is_err(),
            "staging advance requires a committed staging publication"
        );
        assert_eq!(frontier(&db, bundle.registry_id, "edge").await, None);

        commit_staging(&db, &bundle, "staging-advance").await;
        for rejected in [
            advance(&bundle, "staging-deployment", "edge", '9'),
            advance(&bundle, "production-deployment", "edge", STAGING_RECEIPT),
            advance(&bundle, "unrelated-deployment", "edge", STAGING_RECEIPT),
        ] {
            assert!(
                db.advance_release_channel(&rejected, 14).await.is_err(),
                "accepted {rejected:?}"
            );
        }

        db.advance_release_channel(&staged, 14).await.unwrap();
        db.advance_release_channel(&staged, 14).await.unwrap();

        assert_eq!(
            frontier(&db, bundle.registry_id, "edge").await.as_deref(),
            Some("2026.03.0")
        );
        let recorded = db
            .release_channel_operation(bundle.registry_id, "edge", 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            recorded.publication_receipt_digest,
            STAGING_RECEIPT.to_string().repeat(64)
        );
    }

    #[tokio::test]
    async fn production_deployment_still_requires_a_promotion() {
        let db = Database::open_in_memory().await.unwrap();
        let bundle = admitted_bundle(&db, "production-advance").await;
        create_channel(&db, bundle.registry_id, 1, "stable").await;
        commit_staging(&db, &bundle, "production-advance").await;

        let staging_evidence = advance(&bundle, "production-deployment", "stable", STAGING_RECEIPT);
        assert!(
            db.advance_release_channel(&staging_evidence, 14)
                .await
                .is_err(),
            "production advance accepted staging-only evidence"
        );

        promote(&db, &bundle, "production-advance").await;
        let crossed = advance(&bundle, "staging-deployment", "stable", PRODUCTION_RECEIPT);
        assert!(
            db.advance_release_channel(&crossed, 16).await.is_err(),
            "staging advance accepted the production receipt"
        );

        let promoted = advance(
            &bundle,
            "production-deployment",
            "stable",
            PRODUCTION_RECEIPT,
        );
        db.advance_release_channel(&promoted, 16).await.unwrap();
        assert_eq!(
            frontier(&db, bundle.registry_id, "stable").await.as_deref(),
            Some("2026.03.0")
        );
    }

    #[tokio::test]
    async fn first_channel_advance_initializes_channel_row_only_with_valid_evidence() {
        let db = Database::open_in_memory().await.unwrap();
        let bundle = admitted_bundle(&db, "first-release-channel").await;
        commit_staging(&db, &bundle, "first-release-channel").await;

        let unpromoted = advance(
            &bundle,
            "production-deployment",
            "candidate",
            PRODUCTION_RECEIPT,
        );
        assert!(
            db.advance_release_channel(&unpromoted, 14).await.is_err(),
            "unauthorized advance must fail without creating a channel row"
        );
        assert!(
            db.list_channels(bundle.registry_id)
                .await
                .unwrap()
                .is_empty()
        );

        promote(&db, &bundle, "first-release-channel").await;
        db.advance_release_channel(&unpromoted, 16).await.unwrap();
        db.advance_release_channel(&unpromoted, 16).await.unwrap();
        assert_eq!(
            frontier(&db, bundle.registry_id, "candidate")
                .await
                .as_deref(),
            Some("2026.03.0")
        );
    }

    #[tokio::test]
    async fn shared_deployment_keeps_the_promotion_requirement() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("shared-advance", &[], false)
            .await
            .unwrap();
        ready_publication(
            &db,
            registry_id,
            "shared-advance-source",
            "shared-advance-source-generation",
            '1',
            &"c".repeat(64),
        )
        .await;
        let shared = NewReleaseBundle {
            staging_deployment_id: "shared-deployment".into(),
            production_deployment_id: "shared-deployment".into(),
            ..bundle(registry_id)
        };
        db.admit_release_bundle(&shared, "shared-advance-source", 11)
            .await
            .unwrap();
        commit_staging(&db, &shared, "shared-advance").await;
        create_channel(&db, registry_id, 1, "edge").await;

        let staged = advance(&shared, "shared-deployment", "edge", STAGING_RECEIPT);
        assert!(db.advance_release_channel(&staged, 14).await.is_err());
        assert_eq!(frontier(&db, registry_id, "edge").await, None);
    }

    #[tokio::test]
    async fn per_train_channels_advance_and_malformed_names_are_rejected() {
        let db = Database::open_in_memory().await.unwrap();
        let bundle = admitted_bundle(&db, "train-advance").await;
        commit_staging(&db, &bundle, "train-advance").await;
        create_channel(&db, bundle.registry_id, 1, "candidate-2026.12").await;
        create_channel(&db, bundle.registry_id, 2, "stable-2026.13").await;

        let train = advance(
            &bundle,
            "staging-deployment",
            "candidate-2026.12",
            STAGING_RECEIPT,
        );
        db.advance_release_channel(&train, 14).await.unwrap();
        assert_eq!(
            frontier(&db, bundle.registry_id, "candidate-2026.12")
                .await
                .as_deref(),
            Some("2026.03.0")
        );

        for malformed in ["stable-2026.13", "nightly", "stable-"] {
            let operation = advance(&bundle, "staging-deployment", malformed, STAGING_RECEIPT);
            assert!(db.advance_release_channel(&operation, 14).await.is_err());
            assert!(
                db.release_channel_operation(bundle.registry_id, malformed, 1)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn per_train_ledger_migration_retains_baseline_operations() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("hub.db");
        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            connection
                .execute_batch(super::super::MIGRATIONS[0])
                .unwrap();
            connection.execute_batch("CREATE TABLE schema_version(version INTEGER NOT NULL); INSERT INTO schema_version VALUES(1)").unwrap();
        }
        // Populate the actual v1 schema without running successor migrations.
        let backend = crate::backend::SqlxBackend::connect_sqlite(path.to_str().unwrap())
            .await
            .unwrap();
        let db = Database::attach(Box::new(backend));
        let bundle = admitted_bundle(&db, "ledger-upgrade").await;
        commit_staging(&db, &bundle, "ledger-upgrade").await;
        create_channel(&db, bundle.registry_id, 1, "edge").await;
        drop(db);

        // Stage retained history without the successor ledger. The old marker
        // must refuse serving; the additive SQL copy is tested separately.
        let connection = rusqlite::Connection::open(&path).unwrap();
        connection
            .execute(
                "INSERT INTO release_channel_operations
                   (registry_id, channel, prior_generation, new_generation,
                    first_partition, last_partition, manifest_digest,
                    production_receipt_digest, operation_digest, receipt_json,
                    committed_at)
                 VALUES (?1, 'edge', 0, 1, 0, 31, ?2, ?3, ?4, '{\"legacy\":1}', 13)",
                rusqlite::params![
                    bundle.registry_id,
                    bundle.manifest_digest,
                    STAGING_RECEIPT.to_string().repeat(64),
                    "8".repeat(64)
                ],
            )
            .unwrap();
        drop(connection);

        async fn fingerprint(backend: &dyn crate::backend::Backend) -> String {
            let schema = backend
                .query(
                    "SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name",
                    &[],
                )
                .await
                .unwrap();
            let tables = backend
                .query(
                    "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name",
                    &[],
                )
                .await
                .unwrap();
            let mut payloads = Vec::new();
            for table in tables {
                let name: String = table.get(0).unwrap();
                let sql = format!("SELECT * FROM \"{}\"", name.replace('"', "\"\""));
                let mut rows = backend
                    .query(&sql, &[])
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| serde_json::to_string(row).unwrap())
                    .collect::<Vec<_>>();
                rows.sort();
                payloads.push((name, rows));
            }
            serde_json::to_string(&(schema, payloads)).unwrap()
        }

        let backend = crate::backend::SqlxBackend::connect_sqlite(path.to_str().unwrap())
            .await
            .unwrap();
        let before = fingerprint(&backend).await;

        let error = match Database::open(&path).await {
            Ok(_) => panic!("old channel ledger must refuse serving"),
            Err(error) => error,
        };

        assert!(format!("{error:#}").contains(crate::backend::schema_lineage::RESET_REQUIRED));
        assert_eq!(fingerprint(&backend).await, before);

        // Explicit script replay is an isolated legacy SQL compatibility check,
        // not an online upgrade or a serving-identity stamp.
        crate::backend::Backend::execute_batch(
            &backend,
            include_str!("release_channel_advances.sql"),
        )
        .await
        .unwrap();
        let db = Database::attach(Box::new(backend));
        let version: i64 = db
            .backend
            .query_opt("SELECT version FROM schema_version", &[])
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(version, 1);
        let retained = db
            .release_channel_operation(bundle.registry_id, "edge", 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.operation_digest, "8".repeat(64));
        assert_eq!(
            retained.publication_receipt_digest,
            STAGING_RECEIPT.to_string().repeat(64)
        );

        // The copied history keeps the compare-and-swap continuous.
        let stale = advance(&bundle, "staging-deployment", "edge", STAGING_RECEIPT);
        assert!(db.advance_release_channel(&stale, 14).await.is_err());
        let next = NewReleaseChannelOperation {
            prior_generation: 1,
            ..stale
        };
        db.advance_release_channel(&next, 14).await.unwrap();
    }

    #[tokio::test]
    async fn channel_advance_enforces_monotonic_floor_and_fresh_index_attestation() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("channel-floors", &[], false)
            .await
            .unwrap();

        let admit_promoted = |release_id: &str, commit_byte: char, seed: char| {
            let db = &db;
            let release_id = release_id.to_owned();
            async move {
                let manifest = seed.to_string().repeat(64);
                let bundle_digest = format!("{:064x}", seed as u32 + 100);
                let commit = commit_byte.to_string().repeat(40);
                let backing_pub = format!("pub-backing-{seed}");
                ready_publication(
                    db,
                    registry_id,
                    &backing_pub,
                    &format!("gen-backing-{seed}"),
                    seed,
                    &commit,
                )
                .await;
                let prod_pub = format!("pub-prod-{seed}");
                let prod_manifest_char = match seed {
                    '1' => '4',
                    '2' => '5',
                    _ => '6',
                };
                ready_publication(
                    db,
                    registry_id,
                    &prod_pub,
                    &format!("gen-prod-{seed}"),
                    prod_manifest_char,
                    &commit,
                )
                .await;
                let bundle = NewReleaseBundle {
                    bundle_digest: bundle_digest.clone(),
                    registry_id,
                    release_id,
                    manifest_digest: manifest.clone(),
                    registry_base_commit: commit,
                    staging_deployment_id: "staging-deployment".into(),
                    production_deployment_id: "production-deployment".into(),
                };
                db.admit_release_bundle(&bundle, &backing_pub, 10)
                    .await
                    .unwrap();
                let staging_receipt = format!("{:064x}", seed as u32 + 200);
                db.record_release_bundle_publication(
                    &NewReleaseBundlePublication {
                        bundle_digest: bundle_digest.clone(),
                        registry_id,
                        environment: "staging".into(),
                        publication_id: backing_pub,
                        deployment_id: "staging-deployment".into(),
                        receipt_digest: staging_receipt.clone(),
                        receipt_json: "{}".into(),
                        staging_receipt_digest: None,
                    },
                    11,
                )
                .await
                .unwrap();
                let qualification = format!("{:064x}", seed as u32 + 300);
                db.record_release_qualification(
                    &NewReleaseQualification {
                        bundle_digest: bundle_digest.clone(),
                        staging_receipt_digest: staging_receipt.clone(),
                        staging_receipt_json: "{}".into(),
                        qualification_digest: qualification.clone(),
                        receipt_json: "{}".into(),
                    },
                    12,
                )
                .await
                .unwrap();
                let prod_receipt = format!("{:064x}", seed as u32 + 400);
                db.promote_release_bundle(
                    &NewReleaseBundlePublication {
                        bundle_digest: bundle_digest.clone(),
                        registry_id,
                        environment: "production".into(),
                        publication_id: prod_pub,
                        deployment_id: "production-deployment".into(),
                        receipt_digest: prod_receipt.clone(),
                        receipt_json: "{}".into(),
                        staging_receipt_digest: Some(staging_receipt.clone()),
                    },
                    &NewReleasePromotion {
                        bundle_digest,
                        staging_receipt_digest: staging_receipt,
                        qualification_digest: qualification,
                        production_receipt_digest: prod_receipt.clone(),
                    },
                    13,
                )
                .await
                .unwrap();
                (bundle, prod_receipt)
            }
        };

        let (v2, prod_v2) = admit_promoted("2026.04.0", 'a', '1').await;
        let (v1, prod_v1) = admit_promoted("2026.03.0", 'b', '2').await;
        let (v3, prod_v3) = admit_promoted("2026.05.0", 'c', '3').await;

        // PUB-C1: advance to 2026.04.0 records channel_floors = 2026.04.0.
        db.advance_release_channel(
            &NewReleaseChannelOperation {
                registry_id,
                deployment_id: "production-deployment".into(),
                channel: "stable".into(),
                prior_generation: 0,
                first_partition: 0,
                last_partition: 255,
                manifest_digest: v2.manifest_digest.clone(),
                publication_receipt_digest: prod_v2,
                operation_digest: "d".repeat(64),
                receipt_json: "{}".into(),
            },
            20,
        )
        .await
        .unwrap();
        assert_eq!(
            db.channel_floor(registry_id, "stable")
                .await
                .unwrap()
                .as_deref(),
            Some("2026.04.0")
        );

        // Rolling back to 2026.03.0 must be rejected.
        assert!(
            db.advance_release_channel(
                &NewReleaseChannelOperation {
                    registry_id,
                    deployment_id: "production-deployment".into(),
                    channel: "stable".into(),
                    prior_generation: 1,
                    first_partition: 0,
                    last_partition: 255,
                    manifest_digest: v1.manifest_digest,
                    publication_receipt_digest: prod_v1,
                    operation_digest: "e".repeat(64),
                    receipt_json: "{}".into(),
                },
                21,
            )
            .await
            .is_err()
        );

        // PUB-C2: once the registry has a fresh signed index, advancing to v3
        // without an attested `releases` row at v3's base commit must fail.
        let mut snapshot = crate::db::IndexSnapshot {
            commit: "a".repeat(40),
            name: "channel-floors".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.04.0".into(),
                tag_oid: "1".repeat(40),
                commit_oid: "a".repeat(40),
                signer: Some("maint".into()),
                tagged_at: Some(20),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();

        let advance_v3 = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "production-deployment".into(),
            channel: "stable".into(),
            prior_generation: 1,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: v3.manifest_digest,
            publication_receipt_digest: prod_v3,
            operation_digest: "f".repeat(64),
            receipt_json: "{}".into(),
        };
        assert!(db.advance_release_channel(&advance_v3, 22).await.is_err());

        // Once v3 is attested in the signed index at its exact commit, advance succeeds.
        snapshot.commit = "c".repeat(40);
        snapshot.releases.push(crate::db::ReleaseRow {
            semver: "2026.05.0".into(),
            tag_oid: "3".repeat(40),
            commit_oid: "c".repeat(40),
            signer: Some("maint".into()),
            tagged_at: Some(22),
            pack_present: true,
        });
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();
        db.advance_release_channel(&advance_v3, 23).await.unwrap();
        assert_eq!(
            db.channel_floor(registry_id, "stable")
                .await
                .unwrap()
                .as_deref(),
            Some("2026.05.0")
        );
    }

    #[test]
    fn per_train_ledger_migration_replays_after_any_interruption() {
        let migration =
            crate::backend::split_statements(include_str!("release_channel_advances.sql"));
        for cut in 0..=migration.len() {
            let connection = rusqlite::Connection::open_in_memory().unwrap();
            connection
                .execute_batch(super::super::MIGRATIONS[0])
                .unwrap();

            // This test checks statement replay, not release continuity, so
            // the retained row stands alone without its parent evidence.
            connection
                .execute_batch("PRAGMA foreign_keys = OFF")
                .unwrap();
            connection
                .execute_batch(
                    "INSERT INTO release_channel_operations
                       (registry_id, channel, prior_generation, new_generation,
                        first_partition, last_partition, manifest_digest,
                        production_receipt_digest, operation_digest,
                        receipt_json, committed_at)
                     VALUES (1, 'stable', 0, 1, 0, 255, 'manifest', 'receipt',
                             'operation', '{}', 1)",
                )
                .unwrap();

            // Interrupt after `cut` statements, then replay the whole script
            // the way the MySQL migrator does: rewritten statements, with
            // indexes skipped once the catalog shows them.
            for statement in &migration[..cut] {
                connection.execute_batch(statement).unwrap();
            }
            for statement in &migration {
                if let Some((_, index)) = super::super::mysql_migration_index_identity(statement) {
                    let exists: i64 = connection
                        .query_row(
                            "SELECT COUNT(*) FROM sqlite_master
                              WHERE type = 'index' AND name = ?1",
                            [index],
                            |row| row.get(0),
                        )
                        .unwrap();
                    if exists == 1 {
                        continue;
                    }
                }
                let replay = super::super::mysql_replay_safe_migration_sql(statement).replacen(
                    "INSERT IGNORE INTO ",
                    "INSERT OR IGNORE INTO ",
                    1,
                );
                connection
                    .execute_batch(&replay)
                    .unwrap_or_else(|error| panic!("replay after {cut}: {error}\n{replay}"));
            }

            let copied: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM release_channel_advances
                      WHERE channel = 'stable' AND publication_receipt_digest = 'receipt'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(copied, 1, "interruption after {cut} statements");
        }
    }

    #[tokio::test]
    async fn release_chain_ops_succeed_on_committed_publication_retired_by_newer_head() {
        let db = Database::open_in_memory().await.unwrap();
        let org_id = db.create_org("retired-head", "Retired Head").await.unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "main", "public", &[], false)
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let binding_id = db
            .create_topology_binding(
                Some(org_id),
                "retired-head-binding",
                &org.stable_id,
                "registry",
                "r2",
                None,
                Some("retired-head-bucket"),
                Some("registry"),
                Some("https"),
                Some("dns"),
                Some(b"storage.example.invalid"),
                Some(443),
                Some("auto"),
                Some("private"),
            )
            .await
            .unwrap();
        let placement = db
            .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
                surface: crate::db::SurfaceTarget::Registry(registry_id),
                name: "primary".into(),
                binding_id,
                prefix: "p1".into(),
                kind: "complete".into(),
                desired_state: "active".into(),
                hash_range: None,
                desired_read_enabled: true,
                read_order: 0,
                requires_conditional_writes: false,
            })
            .await
            .unwrap();

        let commit_head = |pub_id: &'static str,
                           generation: &'static str,
                           parent: Option<&'static str>,
                           manifest_char: char,
                           commit: &'static str,
                           snap_version: i64,
                           snap_hash: &'static str,
                           ts_hash: &'static str,
                           at: i64| {
            let db = &db;
            let placement_id = placement.id;
            async move {
                db.create_registry_publication(&NewRegistryPublication {
                    publication_id: pub_id.into(),
                    registry_id,
                    generation: generation.into(),
                    manifest_digest: manifest_char.to_string().repeat(64),
                    refs_digest: "f".repeat(64),
                    default_commit: Some(commit.into()),
                    parent_publication_id: parent.map(str::to_owned),
                })
                .await
                .unwrap();
                db.set_registry_publication_placement(
                    &crate::db::SetRegistryPublicationPlacement {
                        publication_id: pub_id.into(),
                        placement_id,
                        required: true,
                        state: "preparing".into(),
                        observed_at: at,
                    },
                )
                .await
                .unwrap();
                let snapshot_path = format!("tuf/{snap_version}.snapshot.json");
                db.admit_registry_publication_manifest_objects(
                    registry_id,
                    pub_id,
                    &[
                        crate::db::RegistryPublicationManifestObject {
                            object_key: snapshot_path,
                            expected_hash: snap_hash.to_string(),
                            expected_size: 10,
                            object_kind: "immutable".into(),
                        },
                        crate::db::RegistryPublicationManifestObject {
                            object_key: "tuf/timestamp.json".into(),
                            expected_hash: ts_hash.to_string(),
                            expected_size: 10,
                            object_kind: "mutable_pointer".into(),
                        },
                    ],
                )
                .await
                .unwrap();
                for obj in db
                    .registry_publication_upload_objects(pub_id)
                    .await
                    .unwrap()
                {
                    db.record_registry_publication_object_presence(
                        pub_id,
                        obj.surface_object_id,
                        placement_id,
                        &obj.expected_hash,
                        obj.expected_size,
                        Some("\"etag\""),
                        at,
                    )
                    .await
                    .unwrap();
                }
                assert!(
                    db.advance_registry_publication(pub_id, "preparing", "writing_pointers", at)
                        .await
                        .unwrap()
                );
                let current_p = db.surface_placement(placement_id).await.unwrap().unwrap();
                let writing_p = db
                    .begin_registry_pointer_advance(
                        pub_id,
                        placement_id,
                        current_p.resource_version,
                        current_p.watermark_resource_version.unwrap(),
                        at,
                    )
                    .await
                    .unwrap();
                db.finalize_registry_pointer_advance(
                    pub_id,
                    placement_id,
                    writing_p.resource_version,
                    writing_p.watermark_resource_version.unwrap(),
                    at,
                )
                .await
                .unwrap();
                let state = db
                    .registry_publication_state(registry_id)
                    .await
                    .unwrap()
                    .unwrap();
                db.commit_ready_registry_publication(
                    registry_id,
                    pub_id,
                    state.resource_version,
                    at,
                )
                .await
                .unwrap();
            }
        };

        let commit_one = "c".repeat(64);
        let commit_two = "d".repeat(64);
        let commit_three = "e".repeat(64);
        let snap_hash = "1".repeat(64);
        let ts_hash = "2".repeat(64);
        let snap_hash2 = "3".repeat(64);
        let ts_hash2 = "4".repeat(64);
        let snap_hash3 = "5".repeat(64);
        let ts_hash3 = "6".repeat(64);

        commit_head(
            "pub-1",
            "gen-1",
            None,
            '1',
            Box::leak(commit_one.clone().into_boxed_str()),
            1,
            Box::leak(snap_hash.clone().into_boxed_str()),
            Box::leak(ts_hash.clone().into_boxed_str()),
            10,
        )
        .await;
        // Supersede pub-1 with pub-2, and pub-2 with pub-3, so BOTH pub-1 and
        // pub-2 are committed retired heads (`state = 'retired'`, `completed_at IS NOT NULL`).
        commit_head(
            "pub-2",
            "gen-2",
            Some("pub-1"),
            '2',
            Box::leak(commit_two.clone().into_boxed_str()),
            2,
            Box::leak(snap_hash2.clone().into_boxed_str()),
            Box::leak(ts_hash2.clone().into_boxed_str()),
            20,
        )
        .await;
        commit_head(
            "pub-3",
            "gen-3",
            Some("pub-2"),
            '3',
            Box::leak(commit_three.clone().into_boxed_str()),
            3,
            Box::leak(snap_hash3.clone().into_boxed_str()),
            Box::leak(ts_hash3.clone().into_boxed_str()),
            21,
        )
        .await;

        let pub1 = db.registry_publication("pub-1").await.unwrap().unwrap();
        let pub2 = db.registry_publication("pub-2").await.unwrap().unwrap();
        assert_eq!(pub1.state, "retired");
        assert!(pub1.completed_at.is_some());
        assert_eq!(pub2.state, "retired");
        assert!(pub2.completed_at.is_some());

        // NEW-PUB-1: all 4 release-chain ops must succeed against retired committed pub-1.
        db.record_release_timestamp_publication(
            &NewReleaseTimestampPublication {
                registry_id,
                snapshot_digest: format!("sha256:{snap_hash}"),
                snapshot_version: 1,
                timestamp_version: 1,
                timestamp_digest: format!("sha256:{ts_hash}"),
                publication_id: "pub-1".into(),
                timestamp_path: "tuf/timestamp.json".into(),
                snapshot_path: "tuf/1.snapshot.json".into(),
            },
            25,
        )
        .await
        .unwrap();

        let bundle = NewReleaseBundle {
            bundle_digest: "a".repeat(64),
            registry_id,
            release_id: "2026.06.0".into(),
            manifest_digest: "b".repeat(64),
            registry_base_commit: commit_one,
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "pub-1", 26).await.unwrap();

        let staging = NewReleaseBundlePublication {
            bundle_digest: bundle.bundle_digest.clone(),
            registry_id,
            environment: "staging".into(),
            publication_id: "pub-1".into(),
            deployment_id: "staging-deployment".into(),
            receipt_digest: "5".repeat(64),
            receipt_json: "{\"environment\":\"staging\"}".into(),
            staging_receipt_digest: None,
        };
        db.record_release_bundle_publication(&staging, 27)
            .await
            .unwrap();

        let qualification = NewReleaseQualification {
            bundle_digest: bundle.bundle_digest.clone(),
            staging_receipt_digest: "5".repeat(64),
            staging_receipt_json: "{\"environment\":\"staging\"}".into(),
            qualification_digest: "6".repeat(64),
            receipt_json: "{\"qualified\":true}".into(),
        };
        db.record_release_qualification(&qualification, 28)
            .await
            .unwrap();

        let production = NewReleaseBundlePublication {
            bundle_digest: bundle.bundle_digest.clone(),
            registry_id,
            environment: "production".into(),
            publication_id: "pub-2".into(),
            deployment_id: "production-deployment".into(),
            receipt_digest: "7".repeat(64),
            receipt_json: "{\"environment\":\"production\"}".into(),
            staging_receipt_digest: Some("5".repeat(64)),
        };
        let promotion = NewReleasePromotion {
            bundle_digest: bundle.bundle_digest.clone(),
            staging_receipt_digest: "5".repeat(64),
            qualification_digest: "6".repeat(64),
            production_receipt_digest: "7".repeat(64),
        };
        db.promote_release_bundle(&production, &promotion, 29)
            .await
            .unwrap();

        // A failed-then-retired publication with an unready required placement must still be rejected.
        db.create_registry_publication(&NewRegistryPublication {
            publication_id: "pub-failed-retired".into(),
            registry_id,
            generation: "gen-failed".into(),
            manifest_digest: "9".repeat(64),
            refs_digest: "f".repeat(64),
            default_commit: Some("e".repeat(64)),
            parent_publication_id: Some("pub-3".into()),
        })
        .await
        .unwrap();
        db.set_registry_publication_placement(&crate::db::SetRegistryPublicationPlacement {
            publication_id: "pub-failed-retired".into(),
            placement_id: placement.id,
            required: true,
            state: "preparing".into(),
            observed_at: 30,
        })
        .await
        .unwrap();
        db.fail_registry_publication("pub-failed-retired", 31)
            .await
            .unwrap();
        assert!(
            db.advance_registry_publication("pub-failed-retired", "failed", "retired", 32)
                .await
                .unwrap()
        );
        let rejected_bundle = NewReleaseBundle {
            bundle_digest: "8".repeat(64),
            registry_id,
            release_id: "2026.07.0".into(),
            manifest_digest: "9".repeat(64),
            registry_base_commit: "e".repeat(64),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        assert!(
            db.admit_release_bundle(&rejected_bundle, "pub-failed-retired", 33)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn channel_advance_fails_closed_on_non_fresh_index_and_survives_empty_channel_snapshot() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("pub-c2-new-pub-4", &[], false)
            .await
            .unwrap();
        ready_publication(&db, registry_id, "src-pub", "src-gen", '1', &"a".repeat(40)).await;
        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "2026.04.0".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: "a".repeat(40),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "src-pub", 10)
            .await
            .unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "src-pub".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        let op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };

        // PUB-C2: stale, pending, and failed index states must all fail closed.
        for state in ["stale", "pending", "failed"] {
            db.backend
                .execute(
                    "UPDATE registry_index SET state = ?2 WHERE registry_id = ?1",
                    &vals![registry_id, state],
                )
                .await
                .unwrap();
            assert!(
                db.advance_release_channel(&op, 12).await.is_err(),
                "channel advance must fail closed when registry_index is '{state}'"
            );
        }

        // Fresh signed index attesting the release allows advance.
        let snapshot = crate::db::IndexSnapshot {
            commit: "a".repeat(40),
            name: "pub-c2-new-pub-4".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.04.0".into(),
                tag_oid: "1".repeat(40),
                commit_oid: "a".repeat(40),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();
        db.advance_release_channel(&op, 13).await.unwrap();

        // NEW-PUB-4: re-applying a snapshot without channels must NOT deactivate
        // the ledger-advanced `edge` channel.
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();
        let active_channels = db.list_channels(registry_id).await.unwrap();
        assert!(
            active_channels
                .iter()
                .any(|c| c.name == "edge" && c.frontier.as_deref() == Some("2026.04.0")),
            "ledger-advanced channel must remain active after snapshot without channels"
        );
    }

    #[tokio::test]
    async fn channel_advance_matches_canonical_release_prefix_against_indexed_semver() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("canonical-prefix-index-match", &[], false)
            .await
            .unwrap();
        let commit = "b".repeat(40);
        ready_publication(&db, registry_id, "src-pub", "src-gen", '1', &commit).await;

        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "release-2026.12.0-dev.20261217.1".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: commit.clone(),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "src-pub", 10)
            .await
            .unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "src-pub".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        // Indexer populates `releases.semver` from the bare Git tag without
        // the `release-` prefix while `release_bundles.release_id` carries it.
        let mismatched_snapshot = crate::db::IndexSnapshot {
            commit: commit.clone(),
            name: "canonical-prefix-index-match".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.20261217.9".into(),
                tag_oid: "1".repeat(40),
                commit_oid: commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &mismatched_snapshot)
            .await
            .unwrap();

        let op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        assert!(
            db.advance_release_channel(&op, 12).await.is_err(),
            "fresh index with a different semver must still reject channel advance"
        );

        let matching_snapshot = crate::db::IndexSnapshot {
            commit: commit.clone(),
            name: "canonical-prefix-index-match".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.20261217.1".into(),
                tag_oid: "1".repeat(40),
                commit_oid: commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &matching_snapshot)
            .await
            .unwrap();

        db.advance_release_channel(&op, 13).await.unwrap();

        let channels = db.list_channels(registry_id).await.unwrap();
        assert!(
            channels.iter().any(|c| {
                c.name == "edge"
                    && c.frontier.as_deref() == Some("release-2026.12.0-dev.20261217.1")
            }),
            "channel frontier must advance to the canonical release bundle ID"
        );
    }

    async fn seed_verified_oci_release_root(
        db: &Database,
        registry_id: i64,
        release_tag: &str,
        commit_oid: &str,
        tag_oid: &str,
        repository_name: &str,
        index_digest: &str,
    ) -> i64 {
        let rel_row = db
            .backend
            .query_opt(
                "SELECT id FROM releases WHERE registry_id = ?1 AND semver = ?2",
                &vals![registry_id, release_tag],
            )
            .await
            .unwrap()
            .expect("indexed release row");
        let release_row_id: i64 = rel_row.get(0).unwrap();

        let repo_id = portable_relational_id(uuid::Uuid::new_v4());
        db.backend
            .execute(
                "INSERT INTO oci_repositories
                   (id, registry_id, name, lifecycle_state, resource_version, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'active', 1, 10, 10)
                 ON CONFLICT(registry_id, name) DO NOTHING",
                &vals![repo_id, registry_id, repository_name],
            )
            .await
            .unwrap();
        let actual_repo_id: i64 = db
            .backend
            .query_opt(
                "SELECT id FROM oci_repositories WHERE registry_id = ?1 AND name = ?2",
                &vals![registry_id, repository_name],
            )
            .await
            .unwrap()
            .expect("oci repository")
            .get(0)
            .unwrap();

        let surface_object_id = portable_relational_id(uuid::Uuid::new_v4());
        let raw_hex = index_digest.strip_prefix("sha256:").unwrap_or(index_digest);
        let partition_key = &raw_hex[..32];
        db.backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key, content_hash, size,
                    lifecycle_state, resource_version, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'immutable', ?4, ?5, 512, 'active', 1, 10, 10)
                 ON CONFLICT(registry_id, object_key) DO NOTHING",
                &vals![
                    surface_object_id,
                    registry_id,
                    format!("oci/blobs/sha256/{raw_hex}"),
                    partition_key,
                    raw_hex
                ],
            )
            .await
            .unwrap();
        let actual_surface_object_id: i64 = db
            .backend
            .query_opt(
                "SELECT id FROM surface_objects WHERE registry_id = ?1 AND object_key = ?2",
                &vals![registry_id, format!("oci/blobs/sha256/{raw_hex}")],
            )
            .await
            .unwrap()
            .expect("surface object")
            .get(0)
            .unwrap();

        db.backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, 512, 'application/vnd.oci.image.index.v1+json', ?3,
                         512, 'active', 10, 10)
                 ON CONFLICT(registry_id, digest) DO NOTHING",
                &vals![registry_id, index_digest, actual_surface_object_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, linked_at, media_type)
                 VALUES (?1, ?2, ?3, 'manifest', 10, 'application/vnd.oci.image.index.v1+json')
                 ON CONFLICT(repository_id, digest) DO NOTHING",
                &vals![actual_repo_id, registry_id, index_digest],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_release_roots
                   (registry_id, release_id, release_tag, repository_id, container_name,
                    index_digest, source_commit, verified_tag_oid, catalog_digest, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 10)",
                &vals![
                    registry_id,
                    release_row_id,
                    release_tag,
                    actual_repo_id,
                    repository_name,
                    index_digest,
                    commit_oid,
                    tag_oid,
                    "e".repeat(64)
                ],
            )
            .await
            .unwrap();
        actual_repo_id
    }

    async fn read_oci_tag(
        db: &Database,
        repository_id: i64,
        name: &str,
    ) -> Option<(String, String)> {
        db.backend
            .query_opt(
                "SELECT digest, source_kind FROM oci_tags
                  WHERE repository_id = ?1 AND name = ?2",
                &vals![repository_id, name],
            )
            .await
            .unwrap()
            .map(|row| (row.get(0).unwrap(), row.get(1).unwrap()))
    }

    #[tokio::test]
    async fn advance_release_channel_atomically_promotes_oci_tags_and_rolls_back_on_conflict() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("atomic-oci-channel", &[], false)
            .await
            .unwrap();
        let commit_oid = "a".repeat(64);
        let tag_oid = "b".repeat(64);
        let index_digest = format!("sha256:{}", "c".repeat(64));
        let conflict_digest = format!("sha256:{}", "d".repeat(64));

        ready_publication(&db, registry_id, "pub-1", "gen-1", '1', &commit_oid).await;
        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "release-2026.12.0".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: commit_oid.clone(),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "pub-1", 10).await.unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "pub-1".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        let snapshot = crate::db::IndexSnapshot {
            commit: commit_oid.clone(),
            name: "atomic-oci-channel".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "release-2026.12.0".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: commit_oid.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();

        let repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "release-2026.12.0",
            &commit_oid,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await;

        // 1. Precondition failure on channel evidence must leave zero OCI tags.
        let bad_evidence = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "9".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        assert!(db.advance_release_channel(&bad_evidence, 12).await.is_err());
        assert!(read_oci_tag(&db, repo_id, "2026.12.0").await.is_none());
        assert!(read_oci_tag(&db, repo_id, "edge").await.is_none());
        assert!(read_oci_tag(&db, repo_id, "latest").await.is_none());

        // 2. Non-stable channel (`edge`) updates `:<version>` and `:edge`, NOT `:latest`.
        let edge_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&edge_op, 13).await.unwrap();
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0").await,
            Some((index_digest.clone(), "release".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "edge").await,
            Some((index_digest.clone(), "channel".to_owned()))
        );
        assert!(read_oci_tag(&db, repo_id, "latest").await.is_none());
        // Idempotent retry verifies both channel projection and OCI tag projection.
        db.advance_release_channel(&edge_op, 13).await.unwrap();

        // 3. Promoting to `stable` atomically updates `:<version>`, `:stable`, AND `:latest`.
        let stable_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "stable".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "5".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&stable_op, 14).await.unwrap();
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0").await,
            Some((index_digest.clone(), "release".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "stable").await,
            Some((index_digest.clone(), "channel".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "latest").await,
            Some((index_digest.clone(), "channel".to_owned()))
        );

        // 4. Atomic rollback: seed a manual `:candidate` tag with a conflicting
        // digest and attempt a `candidate` channel advance. The OCI tag guard
        // must abort the transaction AND roll back the channel advance, channel
        // frontier, and channel floor completely!
        let conflict_hex = conflict_digest.strip_prefix("sha256:").unwrap();
        let conflict_partition = &conflict_hex[..32];
        let conflict_so_id = portable_relational_id(uuid::Uuid::new_v4());
        db.backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key, content_hash, size,
                    lifecycle_state, resource_version, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'immutable', ?4, ?5, 512, 'active', 1, 10, 10)",
                &vals![
                    conflict_so_id,
                    registry_id,
                    format!("oci/blobs/sha256/{conflict_hex}"),
                    conflict_partition,
                    conflict_hex
                ],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, 512, 'application/vnd.oci.image.index.v1+json', ?3,
                         512, 'active', 10, 10)",
                &vals![registry_id, conflict_digest, conflict_so_id],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, linked_at, media_type)
                 VALUES (?1, ?2, ?3, 'manifest', 10, 'application/vnd.oci.image.index.v1+json')",
                &vals![repo_id, registry_id, conflict_digest],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_tags
                   (repository_id, registry_id, name, digest, source_kind, resource_version, updated_at, created_at)
                 VALUES (?1, ?2, 'candidate', ?3, 'manual', 1, 14, 14)",
                &vals![repo_id, registry_id, conflict_digest],
            )
            .await
            .unwrap();

        let blocked_candidate = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "candidate".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "6".repeat(64),
            receipt_json: "{}".into(),
        };
        assert!(
            db.advance_release_channel(&blocked_candidate, 15)
                .await
                .is_err(),
            "manual OCI tag conflict must reject the channel advance"
        );
        // Verify BOTH channel advance and channel floor rolled back completely!
        assert!(
            db.release_channel_operation(registry_id, "candidate", 1)
                .await
                .unwrap()
                .is_none(),
            "channel advance row must roll back when OCI tag precondition fails"
        );
        assert!(
            db.channel_floor(registry_id, "candidate")
                .await
                .unwrap()
                .is_none(),
            "channel floor must roll back when OCI tag precondition fails"
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "candidate").await,
            Some((conflict_digest, "manual".to_owned())),
            "conflicting manual OCI tag must remain untouched"
        );
    }

    async fn read_oci_tag_version_and_updated_at(
        db: &Database,
        repository_id: i64,
        name: &str,
    ) -> Option<(i64, i64)> {
        db.backend
            .query_opt(
                "SELECT resource_version, updated_at FROM oci_tags
                  WHERE repository_id = ?1 AND name = ?2",
                &vals![repository_id, name],
            )
            .await
            .unwrap()
            .map(|row| (row.get(0).unwrap(), row.get(1).unwrap()))
    }

    async fn count_oci_tag_history(db: &Database, repository_id: i64, name: &str) -> i64 {
        db.backend
            .query_opt(
                "SELECT COUNT(*) FROM oci_tag_history
                  WHERE repository_id = ?1 AND name = ?2",
                &vals![repository_id, name],
            )
            .await
            .unwrap()
            .expect("count row")
            .get(0)
            .unwrap()
    }

    async fn setup_release_with_verified_oci_root(
        slug: &str,
    ) -> (Database, i64, i64, NewReleaseBundle, String) {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db.register_registry(slug, &[], false).await.unwrap();
        let commit_oid = "a".repeat(64);
        let tag_oid = "b".repeat(64);
        let index_digest = format!("sha256:{}", "c".repeat(64));

        ready_publication(&db, registry_id, "pub-1", "gen-1", '1', &commit_oid).await;
        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "release-2026.12.0".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: commit_oid.clone(),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "pub-1", 10).await.unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "pub-1".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        let snapshot = crate::db::IndexSnapshot {
            commit: commit_oid.clone(),
            name: slug.into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "release-2026.12.0".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: commit_oid.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();

        let repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "release-2026.12.0",
            &commit_oid,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await;
        (db, registry_id, repo_id, bundle, index_digest)
    }

    #[tokio::test]
    async fn advance_release_channel_same_digest_re_advance_keeps_oci_tag_version_synced_with_history()
     {
        let (db, registry_id, repo_id, bundle, _index_digest) =
            setup_release_with_verified_oci_root("oci-sync-re-advance").await;

        let edge_ring_1 = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 127,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&edge_ring_1, 13).await.unwrap();

        // Advance the second rollout ring on `edge` for the exact same release.
        let edge_ring_2 = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 1,
            first_partition: 128,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "5".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&edge_ring_2, 14).await.unwrap();

        // Promote the exact same release to `stable` (re-touching `:2026.12.0`).
        let stable_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "stable".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "6".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&stable_op, 15).await.unwrap();

        // Same-digest re-advances must keep oci_tags.resource_version synced
        // with oci_tag_history count and leave updated_at untouched.
        for tag in ["2026.12.0", "edge"] {
            assert_eq!(
                read_oci_tag_version_and_updated_at(&db, repo_id, tag).await,
                Some((1, 13)),
                "tag {tag} must not bump resource_version or updated_at on same-digest re-advance"
            );
            assert_eq!(count_oci_tag_history(&db, repo_id, tag).await, 1);
        }
        for tag in ["stable", "latest"] {
            assert_eq!(
                read_oci_tag_version_and_updated_at(&db, repo_id, tag).await,
                Some((1, 15))
            );
            assert_eq!(count_oci_tag_history(&db, repo_id, tag).await, 1);
        }

        let mutation_epoch: i64 = db
            .backend
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .expect("oci_registry_state row")
            .get(0)
            .unwrap();
        assert_eq!(mutation_epoch, 3);
    }

    #[tokio::test]
    async fn advance_release_channel_refuses_manual_version_tag_hijack_even_with_matching_digest() {
        let (db, registry_id, repo_id, bundle, index_digest) =
            setup_release_with_verified_oci_root("oci-manual-version-guard").await;

        db.backend
            .execute(
                "INSERT INTO oci_tags
                   (repository_id, registry_id, name, digest, source_kind,
                    resource_version, updated_at, created_at)
                 VALUES (?1, ?2, '2026.12.0', ?3, 'manual', 1, 12, 12)",
                &vals![repo_id, registry_id, index_digest],
            )
            .await
            .unwrap();

        let edge_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        assert!(
            db.advance_release_channel(&edge_op, 13).await.is_err(),
            "existing manual :<version> tag must not be hijacked into source_kind = 'release'"
        );

        assert!(
            db.release_channel_operation(registry_id, "edge", 1)
                .await
                .unwrap()
                .is_none(),
            "channel advance must roll back on manual :<version> collision"
        );
        assert!(
            db.channel_floor(registry_id, "edge")
                .await
                .unwrap()
                .is_none(),
            "channel floor must roll back on manual :<version> collision"
        );
        assert!(read_oci_tag(&db, repo_id, "edge").await.is_none());
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0").await,
            Some((index_digest, "manual".to_owned()))
        );
    }

    #[tokio::test]
    async fn advance_release_channel_fences_against_oci_gc_lock_and_purge_fence() {
        let (db, registry_id, repo_id, bundle, index_digest) =
            setup_release_with_verified_oci_root("oci-gc-purge-fence").await;

        let edge_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };

        // 1. Active collecting purge fence must reject the advance and roll back.
        db.backend
            .execute(
                "INSERT INTO oci_registry_purge_fences
                   (registry_id, actor_id, idempotency_key, registry_resource_version,
                    captured_mutation_epoch, state, created_at, aborted_at, resource_version)
                 VALUES (?1, 'purge-actor', 'purge-key-1', 1, 0, 'collecting', 12, NULL, 1)",
                &vals![registry_id],
            )
            .await
            .unwrap();
        assert!(
            db.advance_release_channel(&edge_op, 13).await.is_err(),
            "collecting OCI registry purge fence must block channel advance"
        );
        assert!(
            db.release_channel_operation(registry_id, "edge", 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(read_oci_tag(&db, repo_id, "2026.12.0").await.is_none());

        db.backend
            .execute(
                "DELETE FROM oci_registry_purge_fences WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap();

        // 2. Active OCI GC registry lock must also reject the advance and roll back.
        let digest = "f".repeat(64);
        db.backend
            .execute(
                "INSERT INTO oci_gc_runs
                   (id, registry_id, actor_id, plan_idempotency_key, apply_idempotency_key,
                    state, captured_mutation_epoch, applied_mutation_epoch,
                    policy_resource_version, policy_digest, root_set_digest,
                    placement_inventory_digest, topology_digest, plan_digest,
                    confirmation_hash, inventory_object_count, inventory_byte_size,
                    reachable_object_count, planned_bytes, planned_objects,
                    deleted_object_count, deleted_byte_size, placement_action_count,
                    expires_at, created_at, applied_at, finished_at, last_error, resource_version)
                 VALUES ('gc-run-1', ?1, 'gc-actor', 'plan-1', 'apply-1',
                         'applying', 0, 0,
                         1, ?2, ?2,
                         ?2, ?2, ?2,
                         ?2, 1, 512,
                         1, 0, 0,
                         0, 0, 0,
                         100, 12, 12, NULL, NULL, 1)",
                &vals![registry_id, digest],
            )
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
                 VALUES (?1, 'gc-run-1', 12)",
                &vals![registry_id],
            )
            .await
            .unwrap();
        assert!(
            db.advance_release_channel(&edge_op, 14).await.is_err(),
            "active OCI GC registry lock must block channel advance"
        );
        assert!(
            db.release_channel_operation(registry_id, "edge", 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(read_oci_tag(&db, repo_id, "2026.12.0").await.is_none());

        db.backend
            .execute(
                "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap();

        // 3. Once locks and fences clear, the advance succeeds and increments mutation_epoch.
        db.advance_release_channel(&edge_op, 15).await.unwrap();
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0").await,
            Some((index_digest.clone(), "release".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "edge").await,
            Some((index_digest, "channel".to_owned()))
        );
        let mutation_epoch: i64 = db
            .backend
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .expect("oci_registry_state row")
            .get(0)
            .unwrap();
        assert_eq!(mutation_epoch, 1);
    }

    #[tokio::test]
    async fn advance_release_channel_accepts_finalized_release_commit_with_fresh_base_index_and_promotes_oci_tags()
     {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("finalized-release-commit-oci", &[], false)
            .await
            .unwrap();
        let base_commit = "a".repeat(40);
        let release_commit = "b".repeat(40);
        let tag_oid = "c".repeat(40);
        let index_digest = format!("sha256:{}", "d".repeat(64));

        // Real finalized releases pin `registry_base_commit` on the bundle
        // while the signed Git tag and `releases.commit_oid` /
        // `oci_release_roots.source_commit` point to the finalized release commit.
        ready_publication(&db, registry_id, "pub-1", "gen-1", '1', &base_commit).await;
        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "release-2026.12.0-dev.1".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: base_commit.clone(),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "pub-1", 10).await.unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "pub-1".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        let snapshot = crate::db::IndexSnapshot {
            commit: base_commit.clone(),
            name: "finalized-release-commit-oci".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.1".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: release_commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &snapshot).await.unwrap();

        let repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "2026.12.0-dev.1",
            &release_commit,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await;
        // Seed a second OCI root whose `source_commit` points at `base_commit`
        // rather than `releases.commit_oid` (`release_commit`); it must remain
        // excluded because `root.source_commit = rel.commit_oid` still binds
        // every promoted root to the verified signed release tag.
        let mismatched_repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "2026.12.0-dev.1",
            &base_commit,
            &tag_oid,
            "aos-unverified-commit",
            &index_digest,
        )
        .await;

        // 1. Advancing `edge` succeeds, updates channel/partitions/floors, and
        // promotes `:2026.12.0-dev.1` and `:edge` (without touching `:latest`).
        let edge_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "edge".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&edge_op, 12).await.unwrap();
        db.advance_release_channel(&edge_op, 12).await.unwrap();

        let channels = db.list_channels(registry_id).await.unwrap();
        let edge = channels.iter().find(|c| c.name == "edge").unwrap();
        assert_eq!(edge.frontier.as_deref(), Some("release-2026.12.0-dev.1"));
        assert!(
            edge.partitions
                .iter()
                .all(|slot| slot.as_deref() == Some("release-2026.12.0-dev.1"))
        );
        assert_eq!(
            db.channel_floor(registry_id, "edge")
                .await
                .unwrap()
                .as_deref(),
            Some("release-2026.12.0-dev.1")
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0-dev.1").await,
            Some((index_digest.clone(), "release".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "edge").await,
            Some((index_digest.clone(), "channel".to_owned()))
        );
        assert!(read_oci_tag(&db, repo_id, "latest").await.is_none());

        // 2. Advancing `stable` succeeds, updates channel/partitions/floors,
        // and atomically updates `:2026.12.0-dev.1`, `:stable`, and `:latest`.
        let stable_op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "stable".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "5".repeat(64),
            receipt_json: "{}".into(),
        };
        db.advance_release_channel(&stable_op, 13).await.unwrap();
        db.advance_release_channel(&stable_op, 13).await.unwrap();

        let channels = db.list_channels(registry_id).await.unwrap();
        let stable = channels.iter().find(|c| c.name == "stable").unwrap();
        assert_eq!(stable.frontier.as_deref(), Some("release-2026.12.0-dev.1"));
        assert_eq!(
            db.channel_floor(registry_id, "stable")
                .await
                .unwrap()
                .as_deref(),
            Some("release-2026.12.0-dev.1")
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "2026.12.0-dev.1").await,
            Some((index_digest.clone(), "release".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "stable").await,
            Some((index_digest.clone(), "channel".to_owned()))
        );
        assert_eq!(
            read_oci_tag(&db, repo_id, "latest").await,
            Some((index_digest, "channel".to_owned()))
        );
        for tag in ["2026.12.0-dev.1", "edge", "stable", "latest"] {
            assert!(
                read_oci_tag(&db, mismatched_repo_id, tag).await.is_none(),
                "unverified OCI root with mismatched source_commit must not receive tag '{tag}'"
            );
        }
    }

    #[tokio::test]
    async fn advance_release_channel_fails_closed_for_unverified_finalized_release_index_states() {
        let db = Database::open_in_memory().await.unwrap();
        let registry_id = db
            .register_registry("finalized-release-fail-closed", &[], false)
            .await
            .unwrap();
        let base_commit = "a".repeat(40);
        let release_commit = "b".repeat(40);
        let unrelated_commit = "e".repeat(40);
        let tag_oid = "c".repeat(40);
        let index_digest = format!("sha256:{}", "d".repeat(64));

        ready_publication(&db, registry_id, "pub-1", "gen-1", '1', &base_commit).await;
        let bundle = NewReleaseBundle {
            bundle_digest: "1".repeat(64),
            registry_id,
            release_id: "release-2026.12.0-dev.1".into(),
            manifest_digest: "2".repeat(64),
            registry_base_commit: base_commit.clone(),
            staging_deployment_id: "staging-deployment".into(),
            production_deployment_id: "production-deployment".into(),
        };
        db.admit_release_bundle(&bundle, "pub-1", 10).await.unwrap();
        db.record_release_bundle_publication(
            &NewReleaseBundlePublication {
                bundle_digest: bundle.bundle_digest.clone(),
                registry_id,
                environment: "staging".into(),
                publication_id: "pub-1".into(),
                deployment_id: "staging-deployment".into(),
                receipt_digest: "3".repeat(64),
                receipt_json: "{}".into(),
                staging_receipt_digest: None,
            },
            11,
        )
        .await
        .unwrap();

        let op = NewReleaseChannelOperation {
            registry_id,
            deployment_id: "staging-deployment".into(),
            channel: "stable".into(),
            prior_generation: 0,
            first_partition: 0,
            last_partition: 255,
            manifest_digest: bundle.manifest_digest.clone(),
            publication_receipt_digest: "3".repeat(64),
            operation_digest: "4".repeat(64),
            receipt_json: "{}".into(),
        };

        // 1. Fresh index at `base_commit` whose `releases` table contains a
        // different release (missing the target release) must reject.
        let missing_release_snapshot = crate::db::IndexSnapshot {
            commit: base_commit.clone(),
            name: "finalized-release-fail-closed".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.9".into(),
                tag_oid: "9".repeat(40),
                commit_oid: release_commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &missing_release_snapshot)
            .await
            .unwrap();
        assert!(
            db.advance_release_channel(&op, 12).await.is_err(),
            "fresh index at base_commit without the target release row must reject"
        );
        assert!(
            db.release_channel_operation(registry_id, "stable", 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.channel_floor(registry_id, "stable")
                .await
                .unwrap()
                .is_none()
        );

        // 2. Fresh index where NEITHER `idx.last_indexed_commit` NOR
        // `releases.commit_oid` matches `bundle.registry_base_commit` must reject.
        let drifted_snapshot = crate::db::IndexSnapshot {
            commit: unrelated_commit,
            name: "finalized-release-fail-closed".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.1".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: release_commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &drifted_snapshot)
            .await
            .unwrap();
        let repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "2026.12.0-dev.1",
            &release_commit,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await;
        assert!(
            db.advance_release_channel(&op, 13).await.is_err(),
            "fresh index at unrelated commit must reject when release commit also differs from base_commit"
        );
        assert!(
            read_oci_tag(&db, repo_id, "2026.12.0-dev.1")
                .await
                .is_none()
        );
        assert!(read_oci_tag(&db, repo_id, "stable").await.is_none());
        assert!(read_oci_tag(&db, repo_id, "latest").await.is_none());

        // 3. Non-fresh `registry_index.state` must reject even when
        // `last_indexed_commit == base_commit` and `releases` has the row.
        let base_snapshot = crate::db::IndexSnapshot {
            commit: base_commit,
            name: "finalized-release-fail-closed".into(),
            releases: vec![crate::db::ReleaseRow {
                semver: "2026.12.0-dev.1".into(),
                tag_oid: tag_oid.clone(),
                commit_oid: release_commit.clone(),
                signer: Some("maint".into()),
                tagged_at: Some(10),
                pack_present: true,
            }],
            ..Default::default()
        };
        db.apply_snapshot(registry_id, &base_snapshot)
            .await
            .unwrap();
        let repo_id = seed_verified_oci_release_root(
            &db,
            registry_id,
            "2026.12.0-dev.1",
            &release_commit,
            &tag_oid,
            "aos",
            &index_digest,
        )
        .await;
        for state in ["stale", "pending", "failed"] {
            db.backend
                .execute(
                    "UPDATE registry_index SET state = ?2 WHERE registry_id = ?1",
                    &vals![registry_id, state],
                )
                .await
                .unwrap();
            assert!(
                db.advance_release_channel(&op, 14).await.is_err(),
                "finalized release advance must reject when registry_index.state = '{state}'"
            );
            assert!(
                read_oci_tag(&db, repo_id, "2026.12.0-dev.1")
                    .await
                    .is_none()
            );
            assert!(read_oci_tag(&db, repo_id, "stable").await.is_none());
            assert!(read_oci_tag(&db, repo_id, "latest").await.is_none());
        }
        assert!(
            db.release_channel_operation(registry_id, "stable", 1)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            db.channel_floor(registry_id, "stable")
                .await
                .unwrap()
                .is_none()
        );
    }

    async fn ready_pub(
        db: &Database,
        registry_id: i64,
        publication_id: &str,
        digit: char,
        commit: &str,
    ) {
        ready_publication(
            db,
            registry_id,
            publication_id,
            &format!("{publication_id}-gen"),
            digit,
            commit,
        )
        .await;
    }

    async fn verify_direct_production_edge_contract(db: &Database) {
        let andyl_org = db.create_org("andyl", "Andyl").await.unwrap();
        db.create_managed_registry(andyl_org, "", "experimental", "public", &[], true)
            .await
            .unwrap();
        db.create_managed_registry(andyl_org, "", "main", "public", &[], true)
            .await
            .unwrap();
        let acme_org = db.create_org("acme", "Acme").await.unwrap();
        db.create_managed_registry(acme_org, "", "dev", "public", &[], true)
            .await
            .unwrap();

        let exp = db
            .registry_by_slug("andyl/experimental")
            .await
            .unwrap()
            .unwrap();
        let main = db.registry_by_slug("andyl/main").await.unwrap().unwrap();
        let acme = db.registry_by_slug("acme/dev").await.unwrap().unwrap();

        // 1. Single-surface direct production/edge succeeds on both
        //    `andyl/experimental` and self-hosted `acme/dev`.
        for (idx, reg) in [(1_u8, &exp), (2_u8, &acme)] {
            let base_pub = format!("direct-base-{idx}");
            let rel_pub = format!("direct-pub-{idx}");
            ready_pub(db, reg.id, &base_pub, '1', "base-commit-direct").await;
            ready_pub(db, reg.id, &rel_pub, '2', "base-commit-direct").await;

            let bundle_digest = Sha256Digest::of_bytes([idx; 16]).to_string();
            let manifest_digest = Sha256Digest::of_bytes([idx + 10; 16]).to_string();
            let receipt_digest = Sha256Digest::of_bytes([idx + 20; 16]).to_string();
            let op_digest = Sha256Digest::of_bytes([idx + 30; 16]).to_string();

            db.admit_release_bundle(
                &NewReleaseBundle {
                    bundle_digest: bundle_digest.clone(),
                    registry_id: reg.id,
                    release_id: format!("release-2026.9.0-dev.20260929.{idx}"),
                    manifest_digest: manifest_digest.clone(),
                    registry_base_commit: "base-commit-direct".into(),
                    staging_deployment_id: "hub-direct-v1".into(),
                    production_deployment_id: "hub-direct-v1".into(),
                },
                &base_pub,
                100,
            )
            .await
            .unwrap();

            let direct_record = NewReleaseBundlePublication {
                bundle_digest: bundle_digest.clone(),
                registry_id: reg.id,
                environment: "production".into(),
                publication_id: rel_pub.clone(),
                deployment_id: "hub-direct-v1".into(),
                receipt_digest: receipt_digest.clone(),
                receipt_json: "{\"direct\":true}".into(),
                staging_receipt_digest: None,
            };

            // Non-edge direct production destinations fail closed.
            for forbidden_dest in ["production/candidate", "production/stable"] {
                assert!(
                    db.record_release_direct_publication(&direct_record, forbidden_dest, 101)
                        .await
                        .is_err(),
                    "direct production must reject {forbidden_dest}"
                );
            }

            db.record_release_direct_publication(&direct_record, "production/edge", 101)
                .await
                .unwrap();
            // Exact retry is idempotent.
            db.record_release_direct_publication(&direct_record, "production/edge", 101)
                .await
                .unwrap();

            let fetched = db
                .release_bundle_publication(&bundle_digest, "production")
                .await
                .unwrap()
                .expect("direct production receipt must be readable");
            assert_eq!(fetched.receipt_digest, receipt_digest);
            assert!(fetched.staging_receipt_digest.is_none());

            // Non-edge channels MUST fail closed even with a valid direct production/edge receipt.
            for forbidden_channel in ["candidate", "stable"] {
                assert!(
                    db.advance_release_channel(
                        &NewReleaseChannelOperation {
                            registry_id: reg.id,
                            deployment_id: "hub-direct-v1".into(),
                            channel: forbidden_channel.into(),
                            prior_generation: 0,
                            first_partition: 0,
                            last_partition: 255,
                            manifest_digest: manifest_digest.clone(),
                            publication_receipt_digest: receipt_digest.clone(),
                            operation_digest: Sha256Digest::of_bytes(forbidden_channel.as_bytes())
                                .to_string(),
                            receipt_json: "{\"channel\":false}".into(),
                        },
                        102,
                    )
                    .await
                    .is_err(),
                    "direct receipt must never advance {forbidden_channel}"
                );
            }

            // `edge` channel advance succeeds atomically and replays idempotently.
            let edge_op = NewReleaseChannelOperation {
                registry_id: reg.id,
                deployment_id: "hub-direct-v1".into(),
                channel: "edge".into(),
                prior_generation: 0,
                first_partition: 0,
                last_partition: 255,
                manifest_digest: manifest_digest.clone(),
                publication_receipt_digest: receipt_digest.clone(),
                operation_digest: op_digest,
                receipt_json: "{\"channel\":\"edge\"}".into(),
            };
            db.advance_release_channel(&edge_op, 102).await.unwrap();
            db.advance_release_channel(&edge_op, 102).await.unwrap();
            let stored_op = db
                .release_channel_operation(reg.id, "edge", 1)
                .await
                .unwrap()
                .expect("edge channel advance must persist");
            assert_eq!(stored_op.publication_receipt_digest, receipt_digest);
        }

        // 2. `andyl/main` MUST ALWAYS fail closed on direct production publication,
        //    even if a bundle pins equal staging and production deployment ids.
        ready_pub(db, main.id, "main-base", '3', "base-commit-main").await;
        ready_pub(db, main.id, "main-pub", '4', "base-commit-main").await;
        let main_bundle = Sha256Digest::of_bytes(b"main-direct-bundle").to_string();
        db.admit_release_bundle(
            &NewReleaseBundle {
                bundle_digest: main_bundle.clone(),
                registry_id: main.id,
                release_id: "release-2026.9.0-dev.20260929.9".into(),
                manifest_digest: Sha256Digest::of_bytes(b"main-direct-manifest").to_string(),
                registry_base_commit: "base-commit-main".into(),
                staging_deployment_id: "hub-main-v1".into(),
                production_deployment_id: "hub-main-v1".into(),
            },
            "main-base",
            200,
        )
        .await
        .unwrap();
        assert!(
            db.record_release_direct_publication(
                &NewReleaseBundlePublication {
                    bundle_digest: main_bundle,
                    registry_id: main.id,
                    environment: "production".into(),
                    publication_id: "main-pub".into(),
                    deployment_id: "hub-main-v1".into(),
                    receipt_digest: Sha256Digest::of_bytes(b"main-direct-receipt").to_string(),
                    receipt_json: "{\"direct\":false}".into(),
                    staging_receipt_digest: None,
                },
                "production/edge",
                201,
            )
            .await
            .is_err(),
            "andyl/main must never admit direct production publication"
        );

        // 3. Two-surface bundles (distinct staging & production deployments) MUST
        //    fail closed on direct production publication.
        ready_pub(db, exp.id, "two-surf-base", '5', "base-commit-two").await;
        ready_pub(db, exp.id, "two-surf-pub", '6', "base-commit-two").await;
        let two_bundle = Sha256Digest::of_bytes(b"two-surf-bundle").to_string();
        db.admit_release_bundle(
            &NewReleaseBundle {
                bundle_digest: two_bundle.clone(),
                registry_id: exp.id,
                release_id: "release-2026.9.0-dev.20260929.8".into(),
                manifest_digest: Sha256Digest::of_bytes(b"two-surf-manifest").to_string(),
                registry_base_commit: "base-commit-two".into(),
                staging_deployment_id: "hub-staging-v1".into(),
                production_deployment_id: "hub-prod-v1".into(),
            },
            "two-surf-base",
            300,
        )
        .await
        .unwrap();
        assert!(
            db.record_release_direct_publication(
                &NewReleaseBundlePublication {
                    bundle_digest: two_bundle,
                    registry_id: exp.id,
                    environment: "production".into(),
                    publication_id: "two-surf-pub".into(),
                    deployment_id: "hub-prod-v1".into(),
                    receipt_digest: Sha256Digest::of_bytes(b"two-surf-receipt").to_string(),
                    receipt_json: "{\"direct\":false}".into(),
                    staging_receipt_digest: None,
                },
                "production/edge",
                301,
            )
            .await
            .is_err(),
            "two-surface bundle must never admit direct production publication"
        );
    }

    #[tokio::test]
    async fn direct_production_edge_publication_and_channel_advance_fail_closed() {
        let db = Database::open_in_memory().await.unwrap();
        verify_direct_production_edge_contract(&db).await;

        // Also verify in-place forward migration from v33 -> v34 on SQLite.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hub-v33.sqlite");
        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            connection
                .execute_batch(crate::db::SCHEMA_VERSION_DDL)
                .unwrap();
            for script in &crate::db::MIGRATIONS[..33] {
                connection.execute_batch(script).unwrap();
            }
            connection
                .execute(
                    "UPDATE hub_schema_identity SET identity = 'aos-hub/canonical-serving/33'",
                    [],
                )
                .unwrap();
            connection
                .execute("INSERT INTO schema_version(version) VALUES (33)", [])
                .unwrap();
        }
        let migrated = Database::open(&path).await.unwrap();
        verify_direct_production_edge_contract(&migrated).await;
    }

    #[cfg(feature = "postgres")]
    #[tokio::test]
    async fn postgres_direct_production_edge_publication_and_channel_advance_fail_closed() {
        let Some(url) = std::env::var("AOS_HUB_TEST_PG_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
        else {
            eprintln!("SKIPPED: AOS_HUB_TEST_PG_URL is not set");
            return;
        };
        let db = Database::connect(&url).await.unwrap();
        verify_direct_production_edge_contract(&db).await;
    }
}
