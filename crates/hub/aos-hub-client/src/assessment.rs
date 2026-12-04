//! Typed Connect-JSON client methods for `AssessmentService` and `ScanService`.

use anyhow::Result;
use aos_hub_api as pb;

use crate::HubClient;

impl HubClient {
    /// Reads keyset-paginated package assessment status heads for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the Hub rejects access.
    pub async fn get_assessment_status(
        &self,
        req: &pb::GetAssessmentStatusRequest,
    ) -> Result<pb::GetAssessmentStatusResponse> {
        self.call("aos.hub.v1.AssessmentService/GetAssessmentStatus", req)
            .await
    }

    /// Reads an immutable assessment result by scan ID or canonical digest.
    ///
    /// # Errors
    ///
    /// Returns an error if the assessment is not found or the Hub rejects access.
    pub async fn get_assessment(
        &self,
        req: &pb::GetAssessmentRequest,
    ) -> Result<pb::GetAssessmentResponse> {
        self.call("aos.hub.v1.AssessmentService/GetAssessment", req)
            .await
    }

    /// Lists assessment alerts using keyset pagination.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the Hub rejects access.
    pub async fn list_assessment_alerts(
        &self,
        req: &pb::ListAssessmentAlertsRequest,
    ) -> Result<pb::ListAssessmentAlertsResponse> {
        self.call("aos.hub.v1.AssessmentService/ListAssessmentAlerts", req)
            .await
    }

    /// Plans an optimistic-locked alert acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_acknowledge_assessment_alert(
        &self,
        req: &pb::PlanAcknowledgeAssessmentAlertRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/PlanAcknowledgeAssessmentAlert",
            req,
        )
        .await
    }

    /// Applies a reviewed alert acknowledgement plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn acknowledge_assessment_alert(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentAlertResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/AcknowledgeAssessmentAlert",
            req,
        )
        .await
    }

    /// Lists recurring assessment schedules for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the Hub rejects access.
    pub async fn list_assessment_schedules(
        &self,
        req: &pb::ListAssessmentSchedulesRequest,
    ) -> Result<pb::ListAssessmentSchedulesResponse> {
        self.call("aos.hub.v1.AssessmentService/ListAssessmentSchedules", req)
            .await
    }

    /// Plans creation or update of a recurring assessment schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_upsert_assessment_schedule(
        &self,
        req: &pb::PlanUpsertAssessmentScheduleRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/PlanUpsertAssessmentSchedule",
            req,
        )
        .await
    }

    /// Applies a reviewed schedule upsert plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn upsert_assessment_schedule(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentScheduleResponse> {
        self.call("aos.hub.v1.AssessmentService/UpsertAssessmentSchedule", req)
            .await
    }

    /// Plans deletion of a recurring assessment schedule.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_delete_assessment_schedule(
        &self,
        req: &pb::PlanDeleteAssessmentScheduleRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/PlanDeleteAssessmentSchedule",
            req,
        )
        .await
    }

    /// Applies a reviewed schedule deletion plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn delete_assessment_schedule(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::DeleteAssessmentScheduleResponse> {
        self.call("aos.hub.v1.AssessmentService/DeleteAssessmentSchedule", req)
            .await
    }

    /// Lists reviewed security dispositions for a registry.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the Hub rejects access.
    pub async fn list_assessment_dispositions(
        &self,
        req: &pb::ListAssessmentDispositionsRequest,
    ) -> Result<pb::ListAssessmentDispositionsResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/ListAssessmentDispositions",
            req,
        )
        .await
    }

    /// Plans creation of a time-bounded security disposition.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_create_assessment_disposition(
        &self,
        req: &pb::PlanCreateAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/PlanCreateAssessmentDisposition",
            req,
        )
        .await
    }

    /// Applies a reviewed security disposition creation plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn create_assessment_disposition(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentDispositionResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/CreateAssessmentDisposition",
            req,
        )
        .await
    }

    /// Plans revocation of an active security disposition.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_revoke_assessment_disposition(
        &self,
        req: &pb::PlanRevokeAssessmentDispositionRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/PlanRevokeAssessmentDisposition",
            req,
        )
        .await
    }

    /// Applies a reviewed security disposition revocation plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn revoke_assessment_disposition(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentDispositionResponse> {
        self.call(
            "aos.hub.v1.AssessmentService/RevokeAssessmentDisposition",
            req,
        )
        .await
    }

    /// Plans a new package assessment scan request.
    ///
    /// # Errors
    ///
    /// Returns an error if validation fails or the Hub rejects access.
    pub async fn plan_request_scan(
        &self,
        req: &pb::PlanRequestScanRequest,
    ) -> Result<pb::TopologyPlanResponse> {
        self.call("aos.hub.v1.ScanService/PlanRequestScan", req)
            .await
    }

    /// Applies a reviewed scan request plan.
    ///
    /// # Errors
    ///
    /// Returns an error if the plan is stale or the Hub rejects access.
    pub async fn request_scan(
        &self,
        req: &pb::ApplyTopologyPlanRequest,
    ) -> Result<pb::AssessmentScanResponse> {
        self.call("aos.hub.v1.ScanService/RequestScan", req).await
    }

    /// Reads one scan receipt.
    ///
    /// # Errors
    ///
    /// Returns an error if the scan is not found or the Hub rejects access.
    pub async fn get_scan(&self, req: &pb::GetScanRequest) -> Result<pb::AssessmentScanResponse> {
        self.call("aos.hub.v1.ScanService/GetScan", req).await
    }

    /// Lists scan receipts newest-first using keyset pagination.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails or the Hub rejects access.
    pub async fn list_scans(&self, req: &pb::ListScansRequest) -> Result<pb::ListScansResponse> {
        self.call("aos.hub.v1.ScanService/ListScans", req).await
    }

    /// Cancels an active scan.
    ///
    /// # Errors
    ///
    /// Returns an error if the scan is already terminal or the Hub rejects access.
    pub async fn cancel_scan(
        &self,
        req: &pb::CancelScanRequest,
    ) -> Result<pb::AssessmentScanResponse> {
        self.call("aos.hub.v1.ScanService/CancelScan", req).await
    }

    /// Retries a prior scan using its pinned inventory and profiles.
    ///
    /// # Errors
    ///
    /// Returns an error if the scan is not found or the Hub rejects access.
    pub async fn retry_scan(
        &self,
        req: &pb::RetryScanRequest,
    ) -> Result<pb::AssessmentScanResponse> {
        self.call("aos.hub.v1.ScanService/RetryScan", req).await
    }
}
