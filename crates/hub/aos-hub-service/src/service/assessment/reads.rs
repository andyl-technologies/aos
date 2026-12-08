//! Read-only Connect RPC handlers for assessment heads and immutable scan results.

use aos_assessment::evaluator::PackageAssessmentV1;
use aos_assessment::model::AssessmentProfile;
use aos_hub_db::db::AssessmentHeadRecord;

use super::super::{pb, Permission, RpcError, RpcService};

impl RpcService {
    /// Returns keyset-paginated latest assessment heads for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], `req.profile` or `req.page_token` is
    /// invalid, or the backing database query fails.
    pub async fn get_assessment_status(
        &self,
        auth: Option<&str>,
        req: pb::GetAssessmentStatusRequest,
    ) -> Result<pb::GetAssessmentStatusResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;

        let profile_filter = if req.profile.trim().is_empty() {
            None
        } else {
            Some(AssessmentProfile::parse(&req.profile).ok_or_else(|| {
                RpcError::invalid(format!("unsupported assessment profile '{}'", req.profile))
            })?)
        };

        let inventory = self
            .db
            .latest_assessment_inventory(registry.id)
            .await
            .map_err(RpcError::internal)?;
        let page_size = if req.page_size == 0 {
            100
        } else {
            req.page_size
        };
        let page_token = (!req.page_token.is_empty()).then_some(req.page_token.as_str());
        let page = self
            .db
            .list_assessment_heads(registry.id, profile_filter, page_size, page_token)
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;

        Ok(pb::GetAssessmentStatusResponse {
            registry_slug: registry.slug,
            inventory_digest: inventory
                .as_ref()
                .map(|inv| inv.inventory_digest.clone())
                .unwrap_or_default(),
            inventory_revision: inventory.as_ref().map_or(0, |inv| inv.revision),
            heads: page.items.into_iter().map(head_to_pb).collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        })
    }

    /// Returns one immutable assessment result by `scan_id` or `assessment_digest`.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry or assessment does not exist, the caller
    /// lacks [`Permission::AssessmentRead`], neither `scan_id` nor
    /// `assessment_digest` is provided, the scan has not committed a result yet,
    /// or decoding the stored result fails.
    pub async fn get_assessment(
        &self,
        auth: Option<&str>,
        req: pb::GetAssessmentRequest,
    ) -> Result<pb::GetAssessmentResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;

        let scan = if !req.scan_id.is_empty() {
            self.db
                .get_assessment_scan(registry.id, &req.scan_id)
                .await
                .map_err(RpcError::internal)?
        } else if !req.assessment_digest.is_empty() {
            self.db
                .get_assessment_by_digest(registry.id, &req.assessment_digest)
                .await
                .map_err(RpcError::internal)?
        } else {
            return Err(RpcError::invalid(
                "either scan_id or assessment_digest is required",
            ));
        }
        .ok_or_else(|| RpcError::not_found("assessment"))?;

        let raw = scan.result_json.as_deref().ok_or_else(|| {
            RpcError::FailedPrecondition("scan has not committed an assessment result yet".into())
        })?;
        let parsed: PackageAssessmentV1 = serde_json::from_str(raw).map_err(RpcError::internal)?;
        Ok(assessment_to_pb(&scan.scan_id, &parsed))
    }
}

fn head_to_pb(head: AssessmentHeadRecord) -> pb::AssessmentHead {
    pb::AssessmentHead {
        subject_ref: head.subject_ref,
        package_name: head.package_name,
        current_version: head.current_version,
        profile: head.profile.as_str().to_owned(),
        scan_id: head.scan_id,
        assessment_digest: head.assessment_digest,
        coverage_state: head.coverage_state.as_str().to_owned(),
        update_count: head.update_count,
        vulnerability_count: head.vulnerability_count,
        highest_severity: head.highest_severity.as_str().to_owned(),
        evaluated_at: head.evaluated_at,
        expires_at: head.expires_at,
    }
}

fn assessment_to_pb(scan_id: &str, a: &PackageAssessmentV1) -> pb::GetAssessmentResponse {
    pb::GetAssessmentResponse {
        scan_id: scan_id.to_owned(),
        assessment_digest: a.assessment_digest.to_string(),
        evaluated_at: i64::try_from(a.evaluated_at.unix_seconds()).unwrap_or(0),
        subjects_total: a.summary.subjects_total,
        subjects_with_updates: a.summary.subjects_with_updates,
        unresolved_vulnerabilities: a.summary.unresolved_vulnerabilities,
        dispositioned_vulnerabilities: a.summary.dispositioned_vulnerabilities,
        coverage_gaps: a.summary.coverage_gaps,
        subjects: a
            .subjects
            .iter()
            .map(|s| pb::AssessmentSubjectResult {
                subject_ref: s.subject_ref.clone(),
                package_name: s.package_name.clone(),
                current_version: s.current_version.clone(),
                coverage: s
                    .coverage
                    .iter()
                    .map(|c| pb::AssessmentProfileCoverage {
                        profile: c.profile.as_str().to_owned(),
                        state: c.state.as_str().to_owned(),
                        components_total: c.components_total,
                        components_evaluated: c.components_evaluated,
                        reasons: c.reasons.clone(),
                    })
                    .collect(),
                updates: s
                    .updates
                    .iter()
                    .map(|u| pb::AssessmentUpdateFinding {
                        component_name: u.component_name.clone(),
                        current_version: u.current_version.clone(),
                        candidate_version: u.candidate_version.clone(),
                        candidate_upstream_id: u.candidate_upstream_id.clone(),
                        provider: u.provider.clone(),
                    })
                    .collect(),
                vulnerabilities: s
                    .vulnerabilities
                    .iter()
                    .map(|v| pb::AssessmentVulnerabilityFinding {
                        component_name: v.component_name.clone(),
                        advisory_id: v.advisory_id.clone(),
                        aliases: v.aliases.iter().cloned().collect(),
                        severity: v.severity.as_str().to_owned(),
                        cvss_tenths: u32::from(v.cvss_tenths.unwrap_or(0)),
                        known_exploited: v.known_exploited,
                        summary: v.summary.clone(),
                        fixed_version: v.fixed_version.clone().unwrap_or_default(),
                        disposition_id: v
                            .disposition
                            .as_ref()
                            .map(|d| d.disposition_id.clone())
                            .unwrap_or_default(),
                        disposition_decision: v
                            .disposition
                            .as_ref()
                            .map(|d| d.decision.as_str().to_owned())
                            .unwrap_or_default(),
                        references: v.references.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}
