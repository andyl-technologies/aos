//! Runtime-neutral package assessment execution and schedule dispatch.
//!
//! Both the native Hub server and the Cloudflare Worker execute scans through
//! [`execute_assessment_scan`] and dispatch recurring schedules through
//! [`dispatch_due_assessment_schedules`]. Outbound provider HTTP calls cross the
//! narrow [`AssessmentProviderPort`] trait so each runtime supplies its own
//! SSRF-checked transport while sharing identical evaluation, alert
//! reconciliation, and webhook emission logic.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result};
use aos_assessment::evaluator::{evaluate, AssessmentInput, DEFAULT_FRESHNESS_TTL_SECONDS};
use aos_assessment::model::{
    AdvisoryObservation, AdvisoryProvider, AdvisoryRecord, AssessmentProfile, ObservationStatus,
    SecurityIdentity, SubjectDeclaration, Timestamp, UpstreamCandidate, UpstreamObservation,
};
use aos_hub_db::backend::BackendBounds;
use aos_hub_db::db::{AssessmentScanRecord, Database};
use aos_hub_model::domain::{Permission, Role, Scope};
use aos_hub_model::webhook::WebhookEvent;

use crate::jobs::{Job, Queue};

/// Default TTL for cached advisory records in SQL (6 hours).
const ADVISORY_CACHE_TTL_SECS: i64 = 6 * 3_600;

/// Runtime-supplied outbound transport for upstream and advisory provider feeds.
///
/// Implementations enforce SSRF and payload size bounds before returning
/// normalized records parsed via [`aos_assessment::providers`].
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait AssessmentProviderPort: BackendBounds {
    /// Fetches upstream release/tag candidates for one descriptor
    /// (for example `github-releases:owner/repo`, `github-tags:owner/repo`, or `go-releases`).
    async fn fetch_upstream(&self, source_descriptor: &str) -> Result<Vec<UpstreamCandidate>>;

    /// Queries OSV in batch for ecosystem/PURL coordinates, returning vulnerability IDs per query.
    async fn query_osv_batch(&self, queries: &[serde_json::Value]) -> Result<Vec<Vec<String>>>;

    /// Fetches one normalized OSV advisory record by ID.
    async fn fetch_osv_vuln(&self, advisory_id: &str) -> Result<AdvisoryRecord>;

    /// Fetches normalized NVD advisory records matching a CPE prefix (`cpe:2.3:<part>:<vendor>:<product>`).
    async fn fetch_nvd_by_cpe(&self, cpe_prefix: &str) -> Result<Vec<AdvisoryRecord>>;

    /// Fetches the current CISA KEV catalog CVE set.
    async fn fetch_kev_catalog(&self) -> Result<BTreeSet<String>>;
}

/// Fail-closed default provider used when a deployment has no outbound provider configured.
///
/// Every call returns an error so the evaluator records explicit `failed`
/// coverage rather than fabricating a clean result.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnavailableAssessmentProvider;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl AssessmentProviderPort for UnavailableAssessmentProvider {
    async fn fetch_upstream(&self, _source_descriptor: &str) -> Result<Vec<UpstreamCandidate>> {
        anyhow::bail!("outbound assessment provider is not configured")
    }

    async fn query_osv_batch(&self, _queries: &[serde_json::Value]) -> Result<Vec<Vec<String>>> {
        anyhow::bail!("outbound assessment provider is not configured")
    }

    async fn fetch_osv_vuln(&self, _advisory_id: &str) -> Result<AdvisoryRecord> {
        anyhow::bail!("outbound assessment provider is not configured")
    }

    async fn fetch_nvd_by_cpe(&self, _cpe_prefix: &str) -> Result<Vec<AdvisoryRecord>> {
        anyhow::bail!("outbound assessment provider is not configured")
    }

    async fn fetch_kev_catalog(&self) -> Result<BTreeSet<String>> {
        anyhow::bail!("outbound assessment provider is not configured")
    }
}

/// Claims and executes one queued assessment scan, committing results, heads,
/// alert transitions, and webhook events atomically.
///
/// Returns `Ok(None)` if the scan was already claimed, cancelled, or absent.
///
/// # Errors
///
/// Returns an error on unexpected database failures. Provider errors are
/// captured inside the scan's coverage or terminal failure state.
pub async fn execute_assessment_scan(
    db: &Database,
    provider: &dyn AssessmentProviderPort,
    registry_id: i64,
    scan_id: &str,
    now: i64,
) -> Result<Option<AssessmentScanRecord>> {
    if !db.claim_assessment_scan(registry_id, scan_id, now).await? {
        return Ok(None);
    }

    let Some(scan) = db.get_assessment_scan(registry_id, scan_id).await? else {
        return Ok(None);
    };
    let Some(registry) = db.registry_by_id(registry_id).await? else {
        db.fail_assessment_scan(registry_id, scan_id, "registry no longer exists", now)
            .await?;
        return db.get_assessment_scan(registry_id, scan_id).await;
    };

    let outcome = run_scan_body(db, provider, &scan, now).await;
    match outcome {
        Ok((assessment, transitions)) => {
            if let Some(org_id) = registry.org_id {
                let completed_event = WebhookEvent::AssessmentScanCompleted {
                    registry: registry.slug.clone(),
                    scan_id: scan_id.to_owned(),
                    assessment_digest: assessment.assessment_digest.to_string(),
                    updates: assessment.summary.subjects_with_updates,
                    unresolved_vulnerabilities: assessment.summary.unresolved_vulnerabilities,
                    coverage_gaps: assessment.summary.coverage_gaps,
                    at: now,
                };
                if let Err(err) = crate::webhook::dispatch(db, org_id, &completed_event).await {
                    tracing::warn!(
                        org_id,
                        scan_id,
                        error = %err,
                        "failed to dispatch assessment scan completion webhook"
                    );
                }

                for opened in &transitions.opened {
                    let event = WebhookEvent::AssessmentAlertOpened {
                        registry: registry.slug.clone(),
                        alert_id: opened.alert_id.clone(),
                        subject_ref: opened.subject_ref.clone(),
                        finding_key: opened.finding_key.clone(),
                        severity: opened.severity.as_str().to_owned(),
                        at: now,
                    };
                    if let Err(err) = crate::webhook::dispatch(db, org_id, &event).await {
                        tracing::warn!(
                            org_id,
                            scan_id,
                            alert_id = %opened.alert_id,
                            error = %err,
                            "failed to dispatch assessment alert-opened webhook"
                        );
                    }
                }
                for resolved in &transitions.resolved {
                    let event = WebhookEvent::AssessmentAlertResolved {
                        registry: registry.slug.clone(),
                        alert_id: resolved.alert_id.clone(),
                        subject_ref: resolved.subject_ref.clone(),
                        finding_key: resolved.finding_key.clone(),
                        at: now,
                    };
                    if let Err(err) = crate::webhook::dispatch(db, org_id, &event).await {
                        tracing::warn!(
                            org_id,
                            scan_id,
                            alert_id = %resolved.alert_id,
                            error = %err,
                            "failed to dispatch assessment alert-resolved webhook"
                        );
                    }
                }
            }
        }
        Err(error) => {
            let summary = format!("{error:#}");
            db.fail_assessment_scan(registry_id, scan_id, &summary, now)
                .await?;
            if let Some(org_id) = registry.org_id {
                let failed_event = WebhookEvent::AssessmentScanFailed {
                    registry: registry.slug.clone(),
                    scan_id: scan_id.to_owned(),
                    error_summary: summary.chars().take(256).collect(),
                    at: now,
                };
                if let Err(err) = crate::webhook::dispatch(db, org_id, &failed_event).await {
                    tracing::warn!(
                        org_id,
                        scan_id,
                        error = %err,
                        "failed to dispatch assessment scan failure webhook"
                    );
                }
            }
        }
    }

    db.get_assessment_scan(registry_id, scan_id).await
}

async fn run_scan_body(
    db: &Database,
    provider: &dyn AssessmentProviderPort,
    scan: &AssessmentScanRecord,
    now: i64,
) -> Result<(
    aos_assessment::evaluator::PackageAssessmentV1,
    aos_hub_db::db::AlertTransitionSummary,
)> {
    let inventory = db
        .assessment_inventory_by_id(scan.inventory_id)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "pinned assessment inventory {} is missing",
                scan.inventory_id
            )
        })?;
    if inventory.registry_id != scan.registry_id {
        anyhow::bail!(
            "assessment inventory {} belongs to registry {}, not scan registry {}",
            inventory.id,
            inventory.registry_id,
            scan.registry_id
        );
    }

    let evaluated_at = Timestamp::from_unix_seconds(u64::try_from(now.max(0)).unwrap_or(0))?;
    let active_dispositions = db
        .list_assessment_dispositions(scan.registry_id, Some(now))
        .await?
        .into_iter()
        .map(|row| row.to_model())
        .collect::<Result<Vec<_>>>()?;

    let mut upstream_observations = Vec::new();
    let mut advisory_observations = Vec::new();
    let mut advisories = Vec::new();
    let mut kev_cves = BTreeSet::new();

    if scan.profiles.contains(&AssessmentProfile::Updates) {
        for subject in &inventory.subjects {
            for component in &subject.components {
                let Some(source) = component.upstream_source.as_deref() else {
                    continue;
                };
                let provider_label = source.split(':').next().unwrap_or(source).to_owned();
                match provider.fetch_upstream(source).await {
                    Ok(candidates) => {
                        upstream_observations.push(UpstreamObservation {
                            subject_ref: subject.subject_ref.clone(),
                            component_name: component.name.clone(),
                            provider: provider_label,
                            observed_at: evaluated_at,
                            status: ObservationStatus::Complete,
                            candidates,
                            diagnostic: None,
                        });
                    }
                    Err(error) => {
                        upstream_observations.push(UpstreamObservation {
                            subject_ref: subject.subject_ref.clone(),
                            component_name: component.name.clone(),
                            provider: provider_label,
                            observed_at: evaluated_at,
                            status: ObservationStatus::Failed,
                            candidates: Vec::new(),
                            diagnostic: Some(format!("{error:#}")),
                        });
                    }
                }
            }
        }
    }

    if scan.profiles.contains(&AssessmentProfile::Vulnerabilities) {
        if let Ok(kev) = provider.fetch_kev_catalog().await {
            kev_cves = kev;
        }
        collect_advisory_evidence(
            db,
            provider,
            &inventory.subjects,
            &kev_cves,
            evaluated_at,
            now,
            &mut advisory_observations,
            &mut advisories,
        )
        .await;
    }

    let input = AssessmentInput {
        profiles: scan.profiles.clone(),
        evaluated_at,
        freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
        subjects: inventory.subjects,
        upstream_observations,
        advisory_observations,
        advisories,
        kev_cves,
        dispositions: active_dispositions,
    };

    let assessment = evaluate(&input)?;
    let transitions = db
        .complete_assessment_scan(
            scan.registry_id,
            &scan.scan_id,
            &assessment,
            i64::try_from(DEFAULT_FRESHNESS_TTL_SECONDS).unwrap_or(86_400),
            now,
        )
        .await?;

    Ok((assessment, transitions))
}

#[allow(clippy::too_many_arguments)]
async fn collect_advisory_evidence(
    db: &Database,
    provider: &dyn AssessmentProviderPort,
    subjects: &[SubjectDeclaration],
    kev_cves: &BTreeSet<String>,
    observed_at: Timestamp,
    now: i64,
    observations: &mut Vec<AdvisoryObservation>,
    advisories: &mut Vec<AdvisoryRecord>,
) {
    let mut osv_queries = Vec::new();
    let mut osv_targets: Vec<(String, String)> = Vec::new();

    for subject in subjects {
        for component in &subject.components {
            let Some(security) = &component.security else {
                continue;
            };
            for identity in &security.identities {
                match identity {
                    SecurityIdentity::Ecosystem { ecosystem, name } => {
                        osv_queries.push(serde_json::json!({
                            "version": component.current_version,
                            "package": { "ecosystem": ecosystem, "name": name }
                        }));
                        osv_targets.push((subject.subject_ref.clone(), component.name.clone()));
                    }
                    SecurityIdentity::Purl { value } => {
                        let purl = if value.contains('@') {
                            value.clone()
                        } else {
                            format!("{value}@{}", component.current_version)
                        };
                        osv_queries.push(serde_json::json!({ "package": { "purl": purl } }));
                        osv_targets.push((subject.subject_ref.clone(), component.name.clone()));
                    }
                    SecurityIdentity::Cpe { .. } => {
                        if let Some(prefix) = identity.cpe_prefix() {
                            match provider.fetch_nvd_by_cpe(&prefix).await {
                                Ok(records) => {
                                    for record in &records {
                                        let is_kev = kev_cves.contains(&record.advisory_id);
                                        if let Err(err) = db
                                            .put_cached_advisory(
                                                record,
                                                is_kev,
                                                now,
                                                now + ADVISORY_CACHE_TTL_SECS,
                                            )
                                            .await
                                        {
                                            tracing::warn!(
                                                advisory_id = %record.advisory_id,
                                                error = %err,
                                                "failed to cache NVD advisory"
                                            );
                                        }
                                    }
                                    advisories.extend(records);
                                    observations.push(AdvisoryObservation {
                                        subject_ref: subject.subject_ref.clone(),
                                        component_name: component.name.clone(),
                                        provider: AdvisoryProvider::Nvd,
                                        observed_at,
                                        status: ObservationStatus::Complete,
                                        diagnostic: None,
                                    });
                                }
                                Err(error) => {
                                    observations.push(AdvisoryObservation {
                                        subject_ref: subject.subject_ref.clone(),
                                        component_name: component.name.clone(),
                                        provider: AdvisoryProvider::Nvd,
                                        observed_at,
                                        status: ObservationStatus::Failed,
                                        diagnostic: Some(format!("{error:#}")),
                                    });
                                }
                            }
                        }
                    }
                    SecurityIdentity::Git { .. } | SecurityIdentity::Unmapped { .. } => {}
                }
            }
        }
    }

    if !osv_queries.is_empty() {
        match provider.query_osv_batch(&osv_queries).await {
            Ok(id_lists) => {
                let unique_ids: BTreeSet<String> = id_lists.into_iter().flatten().collect();
                let mut all_ok = true;
                for advisory_id in unique_ids {
                    if let Ok(Some(cached)) = db
                        .get_cached_advisory(AdvisoryProvider::Osv, &advisory_id, now)
                        .await
                    {
                        advisories.push(cached);
                        continue;
                    }
                    match provider.fetch_osv_vuln(&advisory_id).await {
                        Ok(record) => {
                            let is_kev = kev_cves.contains(&record.advisory_id)
                                || record.aliases.iter().any(|a| kev_cves.contains(a));
                            if let Err(err) = db
                                .put_cached_advisory(
                                    &record,
                                    is_kev,
                                    now,
                                    now + ADVISORY_CACHE_TTL_SECS,
                                )
                                .await
                            {
                                tracing::warn!(
                                    advisory_id = %record.advisory_id,
                                    error = %err,
                                    "failed to cache OSV advisory"
                                );
                            }
                            advisories.push(record);
                        }
                        Err(_) => all_ok = false,
                    }
                }
                let status = if all_ok {
                    ObservationStatus::Complete
                } else {
                    ObservationStatus::Failed
                };
                for (subject_ref, component_name) in osv_targets {
                    observations.push(AdvisoryObservation {
                        subject_ref,
                        component_name,
                        provider: AdvisoryProvider::Osv,
                        observed_at,
                        status,
                        diagnostic: None,
                    });
                }
            }
            Err(error) => {
                let diag = format!("{error:#}");
                for (subject_ref, component_name) in osv_targets {
                    observations.push(AdvisoryObservation {
                        subject_ref,
                        component_name,
                        provider: AdvisoryProvider::Osv,
                        observed_at,
                        status: ObservationStatus::Failed,
                        diagnostic: Some(diag.clone()),
                    });
                }
            }
        }
    }
}

/// Dispatches due recurring assessment schedules into queued scans and enqueues
/// `Job::RunAssessmentScan` work items.
///
/// Schedules never store bearer tokens or raw JWT claims in SQL; if a schedule
/// names a `service_account_id`, this dispatcher rechecks that the owning
/// organization is active and that the service account currently holds
/// [`Permission::AssessmentScan`] on the registry's authorization scope.
///
/// # Errors
///
/// Returns an error on database or queue failure.
pub async fn dispatch_due_assessment_schedules(
    db: &Database,
    queue: &dyn Queue,
    now: i64,
    limit: u32,
) -> Result<usize> {
    let reclaimed = db
        .reclaim_stale_assessment_scans(
            now,
            aos_hub_db::db::DEFAULT_ASSESSMENT_SCAN_LEASE_SECS,
            limit,
        )
        .await?;
    if reclaimed > 0 {
        tracing::warn!(
            reclaimed,
            "reclaimed stale running assessment scans past execution lease"
        );
    }
    let due = db.list_due_assessment_schedules(now, limit).await?;
    let mut dispatched = 0_usize;

    for schedule in due {
        let next_due = now.saturating_add(schedule.interval_seconds);
        let Some(registry) = db.registry_by_id(schedule.registry_id).await? else {
            continue;
        };
        if let Some(org_id) = registry.org_id
            && !db.org_is_active(org_id).await? {
                let _ = db
                    .advance_assessment_schedule_due(
                        &schedule.schedule_id,
                        schedule.revision,
                        None,
                        next_due,
                        now,
                    )
                    .await?;
                continue;
            }

        if let Some(sa_id) = schedule.service_account_id
            && !service_account_authorized_for_scan(db, sa_id, &registry.scope_key).await? {
                let _ = db
                    .advance_assessment_schedule_due(
                        &schedule.schedule_id,
                        schedule.revision,
                        None,
                        next_due,
                        now,
                    )
                    .await?;
                continue;
            }

        let Some(inventory) = db.latest_assessment_inventory(schedule.registry_id).await? else {
            let _ = db
                .advance_assessment_schedule_due(
                    &schedule.schedule_id,
                    schedule.revision,
                    None,
                    next_due,
                    now,
                )
                .await?;
            continue;
        };

        let slot_key = format!("schedule:{}:{}", schedule.schedule_id, schedule.next_due_at);
        let actor = schedule.service_account_id.map_or_else(
            || format!("schedule:{}", schedule.name),
            |id| format!("sa:{id}"),
        );
        let (scan, created) = db
            .create_assessment_scan(
                schedule.registry_id,
                inventory.id,
                &schedule.profiles,
                &actor,
                Some(&slot_key),
                now,
            )
            .await?;

        let advanced = db
            .advance_assessment_schedule_due(
                &schedule.schedule_id,
                schedule.revision,
                Some(&scan.scan_id),
                next_due,
                now,
            )
            .await?;

        if advanced && created {
            queue
                .enqueue(&Job::RunAssessmentScan {
                    registry_id: schedule.registry_id,
                    scan_id: scan.scan_id,
                })
                .await
                .context("enqueueing scheduled assessment scan")?;
            dispatched += 1;
        }
    }

    Ok(dispatched)
}

async fn service_account_authorized_for_scan(
    db: &Database,
    service_account_id: i64,
    registry_scope_key: &str,
) -> Result<bool> {
    let Some(context) = db.authorization_context(registry_scope_key).await? else {
        return Ok(false);
    };
    let rows = db
        .list_memberships_for("service_account", service_account_id)
        .await?;
    let mut grants = Vec::with_capacity(rows.len());
    for (scope_key, role_str) in rows {
        if let Some(role) = Role::parse(&role_str) {
            grants.push((Scope::parse(&scope_key), role));
        }
    }
    Ok(aos_hub_model::domain::iam::allow(
        &grants,
        Permission::AssessmentScan,
        &context,
    ))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use aos_assessment::model::{
        AdvisoryPackage, AffectedRange, ComponentDeclaration, ComponentSecurity, CpePart,
        DispositionDecision, Severity, VersionScheme,
    };
    use aos_hub_db::db::{AssessmentAlertState, AssessmentScanState};

    struct MockProvider {
        nvd_records: Vec<AdvisoryRecord>,
    }

    #[async_trait::async_trait]
    impl AssessmentProviderPort for MockProvider {
        async fn fetch_upstream(&self, _source: &str) -> Result<Vec<UpstreamCandidate>> {
            Ok(vec![UpstreamCandidate {
                upstream_id: "v1.3.2".into(),
                version: "1.3.2".into(),
                prerelease: false,
                published_at: None,
            }])
        }

        async fn query_osv_batch(&self, queries: &[serde_json::Value]) -> Result<Vec<Vec<String>>> {
            Ok(vec![Vec::new(); queries.len()])
        }

        async fn fetch_osv_vuln(&self, id: &str) -> Result<AdvisoryRecord> {
            anyhow::bail!("unexpected osv lookup {id}")
        }

        async fn fetch_nvd_by_cpe(&self, _cpe_prefix: &str) -> Result<Vec<AdvisoryRecord>> {
            Ok(self.nvd_records.clone())
        }

        async fn fetch_kev_catalog(&self) -> Result<BTreeSet<String>> {
            Ok(BTreeSet::from(["CVE-2026-7777".into()]))
        }
    }

    #[tokio::test]
    async fn scan_executes_opens_alert_and_resolves_after_disposition() {
        let db = Database::open_in_memory().await.expect("db");
        let org_id = db.create_org("acme", "Acme").await.expect("org");
        let reg_id = db
            .create_managed_registry(org_id, "", "os", "public", &[], false)
            .await
            .expect("reg");
        let reg = db
            .registry_by_id(reg_id)
            .await
            .expect("load reg")
            .expect("reg exists");
        let now = 1_770_000_000_i64;
        let subjects = vec![SubjectDeclaration {
            subject_ref: "unit:zlib-1".into(),
            package_name: "zlib".into(),
            current_version: "1.3.1".into(),
            components: vec![ComponentDeclaration {
                name: "main".into(),
                current_version: "1.3.1".into(),
                version_scheme: VersionScheme::Semver,
                series_major: Some(1),
                series_minor: None,
                allow_prerelease: false,
                minimum_age_days: 0,
                upstream_source: Some("github-releases:madler/zlib".into()),
                security: Some(ComponentSecurity {
                    identities: vec![SecurityIdentity::Cpe {
                        part: CpePart::Application,
                        vendor: "zlib".into(),
                        product: "zlib".into(),
                        edition: None,
                        target_software: None,
                        target_hardware: None,
                    }],
                    advisory_sources: vec![AdvisoryProvider::Nvd],
                    dependency_coverage: None,
                }),
            }],
        }];
        let inv = db
            .admit_assessment_inventory(reg.id, &subjects, now)
            .await
            .expect("inv");

        let provider = MockProvider {
            nvd_records: vec![AdvisoryRecord {
                provider: AdvisoryProvider::Nvd,
                advisory_id: "CVE-2026-7777".into(),
                aliases: BTreeSet::new(),
                severity: Severity::Critical,
                cvss_tenths: Some(98),
                summary: "Demo critical CVE".into(),
                withdrawn: false,
                modified_at: None,
                affected: vec![AdvisoryPackage {
                    ecosystem: None,
                    name: None,
                    purl: None,
                    cpe_prefix: Some("cpe:2.3:a:zlib:zlib".into()),
                    ranges: vec![AffectedRange {
                        scheme: VersionScheme::Semver,
                        introduced: Some("1.0.0".into()),
                        fixed: Some("1.3.2".into()),
                        last_affected: None,
                        exact_versions: Vec::new(),
                    }],
                }],
                references: Vec::new(),
            }],
        };

        let (scan1, _) = db
            .create_assessment_scan(
                reg.id,
                inv.id,
                &[
                    AssessmentProfile::Updates,
                    AssessmentProfile::Vulnerabilities,
                ],
                "user:1",
                Some("s1"),
                now,
            )
            .await
            .expect("scan1");

        let completed1 = execute_assessment_scan(&db, &provider, reg.id, &scan1.scan_id, now + 1)
            .await
            .expect("exec1")
            .expect("scan1 present");
        assert_eq!(completed1.state, AssessmentScanState::Completed);
        assert_eq!(completed1.summary_updates, 1);
        assert_eq!(completed1.summary_vulns, 1);

        let open_alerts = db
            .list_assessment_alerts(reg.id, Some(AssessmentAlertState::Open), 50, None)
            .await
            .expect("alerts");
        assert_eq!(open_alerts.items.len(), 1);

        // Add a reviewed disposition and rescan — alert resolves atomically.
        db.create_assessment_disposition(
            reg.id,
            "unit:zlib-1",
            "CVE-2026-7777",
            DispositionDecision::Mitigated,
            "Backport applied",
            now + 86_400,
            "user:1",
            now + 2,
        )
        .await
        .expect("disp");

        let (scan2, _) = db
            .create_assessment_scan(
                reg.id,
                inv.id,
                &[
                    AssessmentProfile::Updates,
                    AssessmentProfile::Vulnerabilities,
                ],
                "user:1",
                Some("s2"),
                now + 3,
            )
            .await
            .expect("scan2");
        let completed2 = execute_assessment_scan(&db, &provider, reg.id, &scan2.scan_id, now + 4)
            .await
            .expect("exec2")
            .expect("scan2 present");
        assert_eq!(completed2.summary_vulns, 0);

        let resolved_alerts = db
            .list_assessment_alerts(reg.id, Some(AssessmentAlertState::Resolved), 50, None)
            .await
            .expect("resolved");
        assert_eq!(resolved_alerts.items.len(), 1);
    }
}
