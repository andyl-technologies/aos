//! Connect RPC handlers for `ScanService` lifecycle operations.

use aos_assessment::model::AssessmentProfile;
use aos_hub_db::db::{AssessmentScanRecord, AssessmentScanState};
use serde::{Deserialize, Serialize};

use super::super::{clock, pb, Job, Permission, RpcError, RpcService};
use super::{parse_proto_profiles, plan_hash};

const PLAN_REQUEST_SCAN: &str = "request_assessment_scan";

#[derive(Serialize, Deserialize)]
struct RequestScanPlan {
    registry_id: i64,
    slug: String,
    inventory_id: i64,
    profiles: Vec<AssessmentProfile>,
}

impl RpcService {
    /// Plans a new package assessment scan against the registry's latest inventory.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentScan`], `req.profiles` contains an unsupported
    /// profile, no inventory has been admitted for the registry, or creating
    /// the control plan fails.
    pub async fn plan_request_scan(
        &self,
        auth: Option<&str>,
        req: pb::PlanRequestScanRequest,
    ) -> Result<pb::TopologyPlanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let profiles = parse_proto_profiles(&req.profiles)?;
        let inventory = self
            .db
            .latest_assessment_inventory(registry.id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| {
                RpcError::FailedPrecondition(
                    "no package assessment inventory has been admitted for this registry".into(),
                )
            })?;
        let input = RequestScanPlan {
            registry_id: registry.id,
            slug: registry.slug.clone(),
            inventory_id: inventory.id,
            profiles: profiles.clone(),
        };
        let confirmation_hash = plan_hash(&input)?;
        self.create_control_plan(
            &claims,
            PLAN_REQUEST_SCAN,
            self.registry_scope(&registry).await?.as_str(),
            &input,
            &req.idempotency_key,
            vec![format!(
                "Queue assessment scan on {} (inventory rev {}, {} subject(s))",
                registry.slug, inventory.revision, inventory.subject_count
            )],
            Vec::new(),
            Some(confirmation_hash),
        )
        .await
    }

    /// Applies a reviewed scan request plan and schedules execution.
    ///
    /// # Errors
    ///
    /// Returns an error if the caller lacks [`Permission::AssessmentScan`], the
    /// plan or confirmation hash is invalid, scan creation or job dispatch fails,
    /// or completing the control plan fails.
    pub async fn request_scan(
        &self,
        auth: Option<&str>,
        req: pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        self.require_control_plan_permission(auth, &req.plan_id, Permission::AssessmentScan)
            .await?;
        if let Some(response) = self
            .replayed_control_result(
                auth,
                &req.plan_id,
                PLAN_REQUEST_SCAN,
                Some(&req.confirmation_hash),
                &req.idempotency_key,
            )
            .await?
        {
            return Ok(response);
        }

        let (plan, input): (_, RequestScanPlan) = self
            .load_control_plan(
                auth,
                &req.plan_id,
                PLAN_REQUEST_SCAN,
                Some(&req.confirmation_hash),
            )
            .await?;
        let registry = self.registry_or_not_found(&input.slug).await?;
        if registry.id != input.registry_id {
            return Err(RpcError::FailedPrecondition(
                "registry identity changed after planning".into(),
            ));
        }
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        self.begin_control_plan_apply(
            auth,
            &req.plan_id,
            PLAN_REQUEST_SCAN,
            &req.idempotency_key,
            Some(&req.confirmation_hash),
        )
        .await?;
        let now = clock::now_unix_secs();
        let (mut scan, created) = self
            .db
            .create_assessment_scan(
                registry.id,
                input.inventory_id,
                &input.profiles,
                &claims.sub,
                Some(&plan.plan_id),
                now,
            )
            .await
            .map_err(RpcError::internal)?;

        if created {
            self.record_assessment_audit(
                &claims,
                &registry,
                Some(&plan.plan_id),
                "assessment.scan.request",
                &format!(
                    "scan_id={} inventory_id={}",
                    scan.scan_id, scan.inventory_id
                ),
            )
            .await;
            scan = self.dispatch_scan_execution(registry.id, scan, now).await?;
        }

        let response = pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        };
        self.complete_control_plan(&plan.plan_id, &req.idempotency_key, &response)
            .await?;
        Ok(response)
    }

    /// Reads one scan receipt scoped to `registry_slug`.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry or scan does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], or the backing database query fails.
    pub async fn get_scan(
        &self,
        auth: Option<&str>,
        req: pb::GetScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let scan = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    /// Lists scan receipts newest-first using keyset pagination.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentRead`], `req.page_token` is malformed, or the
    /// backing database query fails.
    pub async fn list_scans(
        &self,
        auth: Option<&str>,
        req: pb::ListScansRequest,
    ) -> Result<pb::ListScansResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        self.authorize_assessment(auth, &registry, Permission::AssessmentRead)
            .await?;
        let page_size = if req.page_size == 0 {
            50
        } else {
            req.page_size
        };
        let page_token = (!req.page_token.is_empty()).then_some(req.page_token.as_str());
        let page = self
            .db
            .list_assessment_scans(registry.id, page_size, page_token)
            .await
            .map_err(|err| RpcError::invalid(format!("{err:#}")))?;
        Ok(pb::ListScansResponse {
            scans: page
                .items
                .into_iter()
                .map(|s| scan_to_pb(&registry.slug, s))
                .collect(),
            next_page_token: page.next_page_token.unwrap_or_default(),
        })
    }

    /// Cancels a queued or running scan.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry does not exist, the caller lacks
    /// [`Permission::AssessmentScan`], the scan does not exist or is already
    /// terminal, or the database update fails.
    pub async fn cancel_scan(
        &self,
        auth: Option<&str>,
        req: pb::CancelScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let cancelled = self
            .db
            .cancel_assessment_scan(registry.id, &req.scan_id, clock::now_unix_secs())
            .await
            .map_err(RpcError::internal)?;
        if !cancelled {
            return Err(RpcError::FailedPrecondition(
                "scan was not found or is already in a terminal state".into(),
            ));
        }
        let scan = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        self.record_assessment_audit(
            &claims,
            &registry,
            None,
            "assessment.scan.cancel",
            &format!("scan_id={}", scan.scan_id),
        )
        .await;
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    /// Creates a new scan retrying a failed or cancelled prior scan against the
    /// registry's latest admitted inventory.
    ///
    /// At most one retry may be spawned for a given prior scan; concurrent or
    /// repeated retries of the same `scan_id` fail closed.
    ///
    /// # Errors
    ///
    /// Returns an error if the registry or prior scan does not exist, the caller
    /// lacks [`Permission::AssessmentScan`], the prior scan is not `failed` or
    /// `cancelled`, the prior scan was already retried, no valid inventory
    /// exists, or scan creation or dispatch fails.
    pub async fn retry_scan(
        &self,
        auth: Option<&str>,
        req: pb::RetryScanRequest,
    ) -> Result<pb::AssessmentScanResponse, RpcError> {
        let registry = self.registry_or_not_found(&req.registry_slug).await?;
        let claims = self
            .authorize_assessment(auth, &registry, Permission::AssessmentScan)
            .await?;
        let prior = self
            .db
            .get_assessment_scan(registry.id, &req.scan_id)
            .await
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("assessment scan"))?;
        if !matches!(
            prior.state,
            AssessmentScanState::Failed | AssessmentScanState::Cancelled
        ) {
            return Err(RpcError::FailedPrecondition(format!(
                "only failed or cancelled scans may be retried (current state: '{}')",
                prior.state.as_str()
            )));
        }
        let inventory_id = if let Some(latest) = self
            .db
            .latest_assessment_inventory(registry.id)
            .await
            .map_err(RpcError::internal)?
        {
            latest.id
        } else {
            self.db
                .assessment_inventory_by_id(prior.inventory_id)
                .await
                .map_err(RpcError::internal)?
                .filter(|inv| inv.registry_id == registry.id)
                .ok_or_else(|| {
                    RpcError::FailedPrecondition(
                        "no valid assessment inventory exists for this registry".into(),
                    )
                })?
                .id
        };
        let now = clock::now_unix_secs();
        // Enforce at-most-one retry per prior scan atomically through the
        // `(registry_id, idempotency_key)` unique index.
        let retry_key = format!("retry:{}", prior.scan_id);
        let (mut scan, created) = self
            .db
            .create_assessment_scan(
                registry.id,
                inventory_id,
                &prior.profiles,
                &claims.sub,
                Some(&retry_key),
                now,
            )
            .await
            .map_err(RpcError::internal)?;
        if !created {
            return Err(RpcError::FailedPrecondition(format!(
                "scan '{}' has already been retried",
                prior.scan_id
            )));
        }
        self.record_assessment_audit(
            &claims,
            &registry,
            None,
            "assessment.scan.retry",
            &format!(
                "prior_scan_id={} scan_id={} inventory_id={}",
                prior.scan_id, scan.scan_id, scan.inventory_id
            ),
        )
        .await;
        scan = self.dispatch_scan_execution(registry.id, scan, now).await?;
        Ok(pb::AssessmentScanResponse {
            scan: Some(scan_to_pb(&registry.slug, scan)),
        })
    }

    async fn dispatch_scan_execution(
        &self,
        registry_id: i64,
        scan: AssessmentScanRecord,
        now: i64,
    ) -> Result<AssessmentScanRecord, RpcError> {
        if let Some(queue) = &self.maintenance_jobs {
            queue
                .enqueue(&Job::RunAssessmentScan {
                    registry_id,
                    scan_id: scan.scan_id.clone(),
                })
                .await
                .map_err(RpcError::internal)?;
            return Ok(scan);
        }
        if let Some(provider) = &self.assessment_provider
            && let Some(updated) = crate::assessment::execute_assessment_scan(
                &self.db,
                provider.as_ref(),
                registry_id,
                &scan.scan_id,
                now,
            )
            .await
            .map_err(RpcError::internal)?
        {
            return Ok(updated);
        }
        Ok(scan)
    }
}

fn scan_to_pb(slug: &str, scan: AssessmentScanRecord) -> pb::AssessmentScan {
    pb::AssessmentScan {
        scan_id: scan.scan_id,
        registry_slug: slug.to_owned(),
        profiles: scan
            .profiles
            .into_iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        state: scan.state.as_str().to_owned(),
        requested_by: scan.requested_by,
        assessment_digest: scan.assessment_digest.unwrap_or_default(),
        summary_updates: scan.summary_updates,
        summary_vulnerabilities: scan.summary_vulns,
        summary_coverage_gaps: scan.summary_coverage_gaps,
        error_summary: scan.error_summary.unwrap_or_default(),
        created_at: scan.created_at,
        started_at: scan.started_at.unwrap_or(0),
        completed_at: scan.completed_at.unwrap_or(0),
    }
}
