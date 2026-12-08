//! Package assessment, scan lifecycle, and ability-deployment Connect RPC routes.

use axum::Router;

use super::super::transport::{rpc_route, SharedState};

/// Mounts assessment, scan, and ability-deployment RPC handlers onto `r`.
pub(super) fn mount(mut r: Router<SharedState>) -> Router<SharedState> {
    // AssessmentService
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/GetAssessmentStatus",
        get_assessment_status
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/GetAssessment",
        get_assessment
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentAlerts",
        list_assessment_alerts
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanAcknowledgeAssessmentAlert",
        plan_acknowledge_assessment_alert
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/AcknowledgeAssessmentAlert",
        acknowledge_assessment_alert
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentSchedules",
        list_assessment_schedules
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanUpsertAssessmentSchedule",
        plan_upsert_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/UpsertAssessmentSchedule",
        upsert_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanDeleteAssessmentSchedule",
        plan_delete_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/DeleteAssessmentSchedule",
        delete_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentDispositions",
        list_assessment_dispositions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanCreateAssessmentDisposition",
        plan_create_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/CreateAssessmentDisposition",
        create_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanRevokeAssessmentDisposition",
        plan_revoke_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/RevokeAssessmentDisposition",
        revoke_assessment_disposition
    );
    // ScanService
    r = rpc_route!(
        r,
        "/aos.hub.v1.ScanService/PlanRequestScan",
        plan_request_scan
    );
    r = rpc_route!(r, "/aos.hub.v1.ScanService/RequestScan", request_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/GetScan", get_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/ListScans", list_scans);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/CancelScan", cancel_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/RetryScan", retry_scan);
    // AbilityDeploymentService - authenticated, private live reference overlays.
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/PlanConfigureReporter",
        plan_configure_ability_deployment_reporter
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/ConfigureReporter",
        configure_ability_deployment_reporter
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/ReportPackageOverlay",
        report_package_ability_deployment
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/GetPackageOverlay",
        get_package_ability_deployment
    );
    r
}
