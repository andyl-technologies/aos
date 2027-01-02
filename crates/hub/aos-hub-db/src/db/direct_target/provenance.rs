//! Exact committed DirectUpload provenance for a current catalogue copy.
//!
//! An observationally equal hash or ETag cannot reconstruct this source link.
//! Only the verified final transaction installs it; ordinary replacement clears it.

use std::sync::Arc;

use anyhow::{Context as _, Result, ensure};

use crate::direct_upload::DirectObjectIncarnation;
use crate::direct_upload::DirectSessionState;
use crate::direct_upload::DirectUploadTarget;

use super::super::DirectUploadSessionRecord;
use crate::backend::{CheckedStatement, PostgresLockSql};
use crate::db::Database;
use crate::value::Value;

mod postgres;
mod reads;

fn copy_lock(
    predicates: &[String],
    values: Vec<crate::value::Value>,
    native_postgres: bool,
) -> CheckedStatement {
    let mut lock = CheckedStatement::row_lock(
        "object_placements",
        "observed_at",
        predicates.join(" OR "),
        values,
        predicates.len() as u64,
    );
    if native_postgres {
        lock.postgres_lock_sql = Some(PostgresLockSql::new(postgres::copy_locks(predicates.len())));
    }
    // Immutable provenance copies are read-only fences; pointer commits never
    // mutate immutable rows, so PostgreSQL acquires FOR SHARE even in exclusive
    // pointer-commit batches.
    lock.share_postgres_authority();
    lock
}

/// Extracts the exact direct-copy count pinned by a provenance plan's trailing
/// `registry_publications` cardinality fence.
pub(super) fn provenance_direct_copy_count(statements: &[CheckedStatement]) -> Result<i64> {
    let fence = statements
        .last()
        .context("direct provenance cardinality fence absent")?;
    match fence.statement.params.get(1) {
        Some(Value::Int(count)) if *count >= 0 => Ok(*count),
        _ => anyhow::bail!("direct provenance cardinality count malformed"),
    }
}

/// Describes the SQL copy whose explicit DirectUpload source is being checked.
#[derive(Debug, Clone)]
pub struct DirectPresenceProvenance<'a> {
    /// Deployment that owns the retained admission and receipt.
    pub deployment_id: &'a str,
    /// Exact retained session selected by the copy, never a searched receipt.
    pub session_id: &'a str,
    /// Current logical catalogue identity.
    pub surface_object_id: i64,
    /// Current physical placement identity.
    pub placement_id: i64,
    /// Current copy content SHA-256.
    pub sha256: &'a str,
    /// Current copy byte count.
    pub byte_size: i64,
    /// Strong ETag retained by this copy.
    pub etag: &'a str,
    /// Actual provider version; absent for a nonversioned guard stamp.
    pub provider_version: Option<&'a str>,
    /// Placement version observed by the verified final commit.
    pub placement_resource_version: i64,
    /// Writer specification observed by the verified final commit.
    pub write_spec_version: i64,
    /// Binding version observed by the verified final commit.
    pub binding_resource_version: i64,
}

/// Checks a current copy against its exact canonical committed DirectUpload record.
///
/// The caller must load the record named by `copy.session_id`, validate its SQL
/// scalar/document consistency, and fence the copy, receipt and session rows in
/// the transaction that consumes this proof. This pure check neither performs
/// physical discovery nor grants a new provider effect.
///
/// # Errors
/// Rejects a nonterminal or unrelated session, changed source or placement pins,
/// missing original Complete/baseline/guard, or a different final incarnation.
pub fn validate_direct_presence_provenance(
    record: &DirectUploadSessionRecord,
    copy: &DirectPresenceProvenance<'_>,
) -> Result<()> {
    ensure!(
        record.state == DirectSessionState::Committed,
        "direct copy source is not committed"
    );
    ensure!(
        record.admission.session_id == copy.session_id,
        "direct copy source identity differs"
    );
    let DirectUploadTarget::PublicationObject {
        surface_object_id, ..
    } = &record.admission.intent.target
    else {
        anyhow::bail!("direct copy source is not a publication object");
    };
    ensure!(
        i64::try_from(surface_object_id.get())? == copy.surface_object_id,
        "direct copy catalogue differs"
    );
    let complete = record
        .complete_intent
        .as_ref()
        .context("direct copy original Complete absent")?;
    let evidence = record
        .completion_evidence
        .as_ref()
        .context("direct copy positive receipt absent")?;
    evidence.validate_against(&record.admission, copy.deployment_id)?;
    ensure!(
        evidence.sha256 == copy.sha256
            && i64::try_from(evidence.byte_size.get())? == copy.byte_size,
        "direct copy verified source differs"
    );
    let placement = evidence
        .placements
        .iter()
        .find(|item| i64::try_from(item.placement_id.get()).ok() == Some(copy.placement_id))
        .context("direct copy receipt placement absent")?;
    ensure!(
        i64::try_from(placement.placement_resource_version.get())?
            == copy.placement_resource_version
            && i64::try_from(placement.write_spec_version.get())? == copy.write_spec_version
            && i64::try_from(placement.binding_resource_version.get())?
                == copy.binding_resource_version
            && placement.final_etag == copy.etag,
        "direct copy authority or ETag differs"
    );
    let guard = record
        .final_guards
        .iter()
        .find(|item| item.reservation.placement.placement_id == placement.placement_id)
        .context("direct copy final guard absent")?;
    guard.validate_for(&record.admission, complete, evidence, copy.deployment_id)?;
    ensure!(
        record
            .baselines
            .iter()
            .any(|item| item.binding == guard.reservation),
        "direct copy original reservation absent"
    );
    match &placement.final_incarnation {
        DirectObjectIncarnation::ProviderVersion { version } => ensure!(
            copy.provider_version == Some(version.as_str()),
            "direct copy provider incarnation differs"
        ),
        DirectObjectIncarnation::GuardStamp { .. } => ensure!(
            copy.provider_version.is_none(),
            "direct guard stamp is not a provider version"
        ),
    }
    Ok(())
}

impl Database {
    /// Locks and checks exact terminal sources of required immutable Direct copies.
    ///
    /// Immutable copies are paginated in catalogue order (`LIMIT 2048` on native
    /// PostgreSQL, `LIMIT 128` on SQLite/Worker/MySQL) and each page's distinct
    /// canonical sources are batch-loaded through the complete canonical reader,
    /// then dropped when the page finishes. Native builds pipeline up to four
    /// keyset pages concurrently while preserving exact catalogue order; Wasm
    /// streams one page at a time. Compact source tuples and exact copy
    /// tuples are bounded to 65,536 copies and 11,000 checked statements;
    /// exceeding either limit refuses before pointer effects. Predicates are
    /// grouped below 96 parameters for SQLite/Worker and MySQL; PostgreSQL uses
    /// bounded tuple groups of at most 20,480 parameters (2,048 copy tuples or
    /// 4,096 source tuples, well within the 32,768 parameter bound) to minimize
    /// per-transaction round trips.
    /// Terminal originals and receipts are immutable through production APIs:
    /// completion inserts once, exact replay is
    /// read-only, and Abort cannot alter a committed source.
    ///
    /// Callers append this plan after catalogue locks and before presence locks,
    /// then recheck the immutable barrier in the same checked transaction.
    ///
    /// # Errors
    /// Rejects missing or noncanonical sources, unrelated copies, changed tuples,
    /// excessive dependency sets, or database failure. Provider bytes are not read.
    pub async fn direct_publication_provenance_locks(
        &self,
        publication: &str,
    ) -> Result<Vec<CheckedStatement>> {
        Ok(self
            .direct_publication_provenance_locks_shared(publication)
            .await?
            .to_vec())
    }

    /// Returns the shared cached provenance plan without deep-cloning it.
    pub(super) async fn direct_publication_provenance_locks_shared(
        &self,
        publication: &str,
    ) -> Result<Arc<[CheckedStatement]>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let reader = self.detached_reader();
            let publication_owned = publication.to_owned();
            super::plan_scope::publication_plan(self, publication, move || async move {
                reader
                    .build_direct_publication_provenance_locks(&publication_owned)
                    .await
            })
            .await
        }

        #[cfg(target_arch = "wasm32")]
        {
            super::plan_scope::publication_plan(self, publication, || {
                self.build_direct_publication_provenance_locks(publication)
            })
            .await
        }
    }

    async fn build_direct_publication_provenance_locks(
        &self,
        publication: &str,
    ) -> Result<Vec<CheckedStatement>> {
        const MAX_COPIES: i64 = 65_536;
        const MAX_STATEMENTS: usize = 11_000;
        #[cfg(not(target_arch = "wasm32"))]
        const MAX_CONCURRENT_PAGES: usize = 4;
        #[cfg(not(target_arch = "wasm32"))]
        let started = tokio::time::Instant::now();

        let native_postgres = self.backend.dialect() == crate::dialect::Dialect::Postgres;
        let (copy_page_size, copy_group_size, source_group_size) =
            provenance_batch_bounds(native_postgres);
        let count = self.backend.query_opt(
            "SELECT COUNT(*) FROM registry_publication_objects object
             JOIN registry_publication_placements required ON required.publication_id = object.publication_id AND required.required = 1
             JOIN object_placements presence ON presence.surface_object_id = object.surface_object_id AND presence.placement_id = required.placement_id
             WHERE object.publication_id = ?1 AND object.object_kind = 'immutable' AND presence.direct_upload_session_id IS NOT NULL",
            &vals![publication],
        ).await?.context("direct copy count absent")?.get::<i64>(0)?;
        ensure!(
            (0..=MAX_COPIES).contains(&count),
            "direct provenance dependency set exceeds bound"
        );

        let page_sql = format!(
            "SELECT presence.surface_object_id, presence.placement_id, presence.direct_upload_session_id,
                    presence.observed_hash, presence.observed_size, presence.etag, presence.provider_version,
                    presence.observed_placement_resource_version, presence.observed_write_spec_version,
                    presence.observed_binding_resource_version, session.deployment_id
             FROM registry_publication_objects object
             JOIN registry_publication_placements required ON required.publication_id = object.publication_id AND required.required = 1
             JOIN object_placements presence ON presence.surface_object_id = object.surface_object_id AND presence.placement_id = required.placement_id
             JOIN direct_upload_sessions session ON session.session_id = presence.direct_upload_session_id
             WHERE object.publication_id = ?1 AND object.object_kind = 'immutable'
               AND object.surface_object_id >= ?2
               AND (object.surface_object_id > ?2 OR required.placement_id > ?3)
             ORDER BY object.surface_object_id, required.placement_id LIMIT {copy_page_size}"
        );
        let mut sources = std::collections::BTreeMap::<String, (String, i64, String)>::new();
        let mut copy_checks = Vec::new();
        let mut copy_predicates = Vec::new();
        let mut copy_values = Vec::new();
        let mut seen = 0_i64;
        let mut consume_page = |verified: Vec<reads::VerifiedCopy>| -> Result<(i64, i64)> {
            let mut last_cursor = (0_i64, 0_i64);
            for copy in verified {
                seen = seen.checked_add(1).context("direct copy count overflow")?;
                ensure!(
                    seen <= MAX_COPIES,
                    "direct provenance dependency set exceeds bound"
                );
                if let Some(original) =
                    sources.insert(copy.session.clone(), copy.source_tuple.clone())
                {
                    ensure!(
                        original == copy.source_tuple,
                        "direct source changed during provenance read"
                    );
                }
                let start = copy_values.len() + 1;
                copy_predicates.push(format!("(surface_object_id = ?{start} AND placement_id = ?{} AND direct_upload_session_id = ?{}
                    AND state = 'present' AND observed_hash = ?{} AND observed_size = ?{} AND etag = ?{}
                    AND ((CAST(?{} AS VARCHAR) IS NULL AND provider_version IS NULL) OR provider_version = ?{})
                    AND observed_placement_resource_version = ?{} AND observed_write_spec_version = ?{} AND observed_binding_resource_version = ?{})",
                    start+1, start+2, start+3, start+4, start+5, start+6, start+6, start+7, start+8, start+9));
                copy_values.extend(copy.values);
                if copy_predicates.len() == copy_group_size {
                    copy_checks.push(copy_lock(
                        &copy_predicates,
                        std::mem::take(&mut copy_values),
                        native_postgres,
                    ));
                    copy_predicates.clear();
                }
                last_cursor = copy.cursor;
            }
            Ok(last_cursor)
        };

        #[cfg(not(target_arch = "wasm32"))]
        {
            struct PageTaskQueue(
                std::collections::VecDeque<
                    tokio::task::JoinHandle<Result<Vec<reads::VerifiedCopy>>>,
                >,
            );

            impl Drop for PageTaskQueue {
                fn drop(&mut self) {
                    for handle in self.0.drain(..) {
                        handle.abort();
                    }
                }
            }

            let mut in_flight = PageTaskQueue(std::collections::VecDeque::with_capacity(
                MAX_CONCURRENT_PAGES,
            ));
            let mut cursor = (0_i64, 0_i64);
            let mut exhausted = false;

            loop {
                while !exhausted && in_flight.0.len() < MAX_CONCURRENT_PAGES {
                    let rows = self
                        .backend
                        .query(&page_sql, &vals![publication, cursor.0, cursor.1])
                        .await?;
                    if rows.is_empty() {
                        exhausted = true;
                        break;
                    }
                    let last = rows
                        .last()
                        .context("direct provenance page cursor absent")?;
                    cursor = (last.get::<i64>(0)?, last.get::<i64>(1)?);
                    let page_reader = self.detached_reader();
                    in_flight.0.push_back(tokio::spawn(async move {
                        reads::copies(&page_reader, rows).await
                    }));
                }
                let Some(handle) = in_flight.0.pop_front() else {
                    break;
                };
                let verified = handle
                    .await
                    .context("direct provenance page verification task failed")??;
                let _ = consume_page(verified)?;
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            let mut cursor = (0_i64, 0_i64);
            loop {
                let rows = self
                    .backend
                    .query(&page_sql, &vals![publication, cursor.0, cursor.1])
                    .await?;
                if rows.is_empty() {
                    break;
                }
                cursor = consume_page(reads::copies(self, rows).await?)?;
            }
        }

        ensure!(
            seen == count,
            "direct provenance source set changed during read"
        );
        if !copy_predicates.is_empty() {
            copy_checks.push(copy_lock(&copy_predicates, copy_values, native_postgres));
        }

        // Lock terminal completion receipts before exact source and copy tuple
        // fences. The tuple locks below already lock every committed source in
        // `direct_upload_sessions` and every direct copy in `object_placements`,
        // avoiding redundant set-level double-locking of those rows.
        let source_count = sources.len();
        let mut statements = Vec::new();
        if !sources.is_empty() {
            let selected = "SELECT DISTINCT presence.direct_upload_session_id FROM registry_publication_objects object
                JOIN registry_publication_placements required ON required.publication_id = object.publication_id AND required.required = 1
                JOIN object_placements presence ON presence.surface_object_id = object.surface_object_id AND presence.placement_id = required.placement_id
                WHERE object.publication_id = ?1 AND object.object_kind = 'immutable' AND presence.direct_upload_session_id IS NOT NULL";
            let mut receipts_lock = CheckedStatement::row_lock(
                "direct_upload_completion_receipts",
                "committed_at",
                format!("session_id IN ({selected})"),
                vals![publication],
                sources.len() as u64,
            );
            receipts_lock.share_postgres_authority();
            statements.push(receipts_lock);
        }
        let source_rows = sources.into_iter().collect::<Vec<_>>();
        for group in source_rows.chunks(source_group_size) {
            let mut predicates = Vec::new();
            let mut values = Vec::new();
            for (session, (fingerprint, version, evidence_digest)) in group {
                let start = values.len() + 1;
                predicates.push(format!("(session_id = ?{start} AND logical_fingerprint = ?{} AND resource_version = ?{}
                    AND EXISTS (SELECT 1 FROM direct_upload_completion_receipts receipt WHERE receipt.session_id = direct_upload_sessions.session_id AND receipt.evidence_digest = ?{}))", start+1, start+2, start+3));
                values.extend(vals![session, fingerprint, version, evidence_digest]);
            }
            let mut lock = CheckedStatement::row_lock(
                "direct_upload_sessions",
                "updated_at",
                format!("state = 'committed' AND ({})", predicates.join(" OR ")),
                values,
                group.len() as u64,
            );
            if native_postgres {
                lock.postgres_lock_sql =
                    Some(PostgresLockSql::new(postgres::source_locks(group.len())));
            }
            lock.share_postgres_authority();
            statements.push(lock);
        }
        statements.extend(copy_checks);
        // New links appearing after preflight cannot bypass typed validation.
        // Shared on PostgreSQL so it matches `shared_parent_locks`'s FOR SHARE
        // lock on `registry_publications` (zero lock-upgrade deadlock) while
        // still blocking every concurrent publication phase or manifest writer.
        let mut cardinality_fence = CheckedStatement::row_lock(
            "registry_publications",
            "mutation_version",
            "publication_id = ?1
               AND (SELECT COUNT(*) FROM registry_publication_objects object
                 JOIN registry_publication_placements required ON required.publication_id = object.publication_id AND required.required = 1
                 JOIN object_placements presence ON presence.surface_object_id = object.surface_object_id AND presence.placement_id = required.placement_id
                 WHERE object.publication_id = ?1 AND object.object_kind = 'immutable' AND presence.direct_upload_session_id IS NOT NULL) = ?2",
            vals![publication, count],
            1,
        );
        cardinality_fence.share_postgres_authority();
        statements.push(cardinality_fence);
        ensure!(
            statements.len() <= MAX_STATEMENTS,
            "direct provenance SQL plan exceeds bound"
        );
        #[cfg(not(target_arch = "wasm32"))]
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        #[cfg(target_arch = "wasm32")]
        let elapsed_ms = 0_u64;
        tracing::info!(
            publication_id = publication,
            copy_count = seen,
            source_count,
            statement_count = statements.len(),
            elapsed_ms,
            "built direct publication provenance plan"
        );
        Ok(statements)
    }
}

/// Returns `(copy_page_size, copy_group_size, source_group_size)` for the
/// active SQL dialect.
///
/// Worker/SQLite/MySQL keep their 96-parameter bound (`8 * 10 = 80` copy
/// params; `24 * 4 = 96` source params). Native PostgreSQL uses larger keyset
/// pages (`1 + 2,048 = 2,049 <= 32,768`) and tuple groups (`2,048 * 10 =
/// 20,480 <= 32,768`; `4,096 * 4 = 16,384 <= 32,768`) with identical
/// predicates and exact row-count fences.
fn provenance_batch_bounds(native_postgres: bool) -> (usize, usize, usize) {
    if native_postgres {
        (2048, 2048, 4096)
    } else {
        (128, 8, 24)
    }
}

#[cfg(test)]
mod bounds_tests {
    use super::provenance_batch_bounds;

    #[test]
    fn dialect_provenance_bounds_respect_parameter_limits() {
        let (pg_page, pg_copy, pg_source) = provenance_batch_bounds(true);
        assert_eq!((pg_page, pg_copy, pg_source), (2048, 2048, 4096));
        assert!(1 + pg_page <= 32_768);
        assert!(pg_copy * 10 <= 32_768);
        assert!(pg_source * 4 <= 32_768);

        let (portable_page, portable_copy, portable_source) = provenance_batch_bounds(false);
        assert_eq!(
            (portable_page, portable_copy, portable_source),
            (128, 8, 24)
        );
        // MySQL expands the reused nullable provider_version placeholder to 11 params per copy.
        assert!(portable_copy * 11 <= 96);
        assert!(portable_source * 4 <= 96);
    }
}
