//! Package assessment, scan lifecycle, and ability-deployment Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{rpc_dispatch, rpc_known, RpcFuture};

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("AssessmentService", "GetAssessmentStatus") => get_assessment_status,
            ("AssessmentService", "GetAssessment") => get_assessment,
            ("AssessmentService", "ListAssessmentAlerts") => list_assessment_alerts,
            ("AssessmentService", "PlanAcknowledgeAssessmentAlert") => plan_acknowledge_assessment_alert,
            ("AssessmentService", "AcknowledgeAssessmentAlert") => acknowledge_assessment_alert,
            ("AssessmentService", "ListAssessmentSchedules") => list_assessment_schedules,
            ("AssessmentService", "PlanUpsertAssessmentSchedule") => plan_upsert_assessment_schedule,
            ("AssessmentService", "UpsertAssessmentSchedule") => upsert_assessment_schedule,
            ("AssessmentService", "PlanDeleteAssessmentSchedule") => plan_delete_assessment_schedule,
            ("AssessmentService", "DeleteAssessmentSchedule") => delete_assessment_schedule,
            ("AssessmentService", "ListAssessmentDispositions") => list_assessment_dispositions,
            ("AssessmentService", "PlanCreateAssessmentDisposition") => plan_create_assessment_disposition,
            ("AssessmentService", "CreateAssessmentDisposition") => create_assessment_disposition,
            ("AssessmentService", "PlanRevokeAssessmentDisposition") => plan_revoke_assessment_disposition,
            ("AssessmentService", "RevokeAssessmentDisposition") => revoke_assessment_disposition,
            ("ScanService", "PlanRequestScan") => plan_request_scan,
            ("ScanService", "RequestScan") => request_scan,
            ("ScanService", "GetScan") => get_scan,
            ("ScanService", "ListScans") => list_scans,
            ("ScanService", "CancelScan") => cancel_scan,
            ("ScanService", "RetryScan") => retry_scan,
            ("AbilityDeploymentService", "PlanConfigureReporter") => plan_configure_ability_deployment_reporter,
            ("AbilityDeploymentService", "ConfigureReporter") => configure_ability_deployment_reporter,
            ("AbilityDeploymentService", "ReportPackageOverlay") => report_package_ability_deployment,
            ("AbilityDeploymentService", "GetPackageOverlay") => get_package_ability_deployment,
        })
    };
}

pub(super) fn is_known(service: &str, method: &str) -> bool {
    routes!(rpc_known, service, method)
}

pub(super) fn dispatch(
    service: &str,
    method: &str,
    svc: Arc<RpcService>,
    auth: Option<String>,
    body: Bytes,
) -> Option<RpcFuture> {
    routes!(rpc_dispatch, service, method, svc, auth, body)
}
