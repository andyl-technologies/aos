//! Repository-backed attempt and completion admission for the packaged executor pool.

use std::collections::BTreeSet;
use std::sync::Arc;

use crucible_campaign::{
    AttemptId, CampaignLineageId, CampaignRepository, CampaignRepositoryError,
    ExecutorCompatibilityProfile, ExecutorRejection, FindingCandidateBundleId, ObservationId,
    ScenarioArtifactId, SubmitAttemptRequest,
};

use crate::{AttemptAdmissionValidator, CompletionValidationFailure};

#[derive(Clone)]
pub(super) struct PackagedAttemptAdmission {
    repository: Arc<CampaignRepository>,
    profile: ExecutorCompatibilityProfile,
    scenarios: BTreeSet<ScenarioArtifactId>,
}

impl PackagedAttemptAdmission {
    pub(super) fn new(
        repository: Arc<CampaignRepository>,
        profile: ExecutorCompatibilityProfile,
        scenarios: BTreeSet<ScenarioArtifactId>,
    ) -> Self {
        Self {
            repository,
            profile,
            scenarios,
        }
    }

    fn validate_scenario(&self, request: &SubmitAttemptRequest) -> Result<(), ExecutorRejection> {
        self.validate_lineage_scenario(request.lineage())
    }

    fn validate_lineage_scenario(
        &self,
        lineage: CampaignLineageId,
    ) -> Result<(), ExecutorRejection> {
        let lineage = self
            .repository
            .load_lineage(lineage)
            .map_err(|error| error.executor_rejection())?;
        if !self.scenarios.contains(&lineage.scenario_content()) {
            return Err(ExecutorRejection::Incompatible);
        }
        Ok(())
    }
}

impl AttemptAdmissionValidator for PackagedAttemptAdmission {
    fn validate(&self, request: &SubmitAttemptRequest) -> Result<(), ExecutorRejection> {
        self.repository
            .validate_executor_request_with_profile(request, &self.profile)
            .map_err(|error| error.executor_rejection())?;
        self.validate_scenario(request)
    }

    fn validate_execution_scope(
        &self,
        request: &SubmitAttemptRequest,
    ) -> Result<(), ExecutorRejection> {
        self.repository
            .validate_executor_execution_scope_with_profile(request, &self.profile)
            .map_err(|error| error.executor_rejection())?;
        self.validate_scenario(request)
    }

    fn selected_savepoint_source_attempt(
        &self,
        request: &SubmitAttemptRequest,
    ) -> Result<Option<crucible_campaign::AttemptId>, ExecutorRejection> {
        self.repository
            .executor_selected_savepoint_source_attempt(request)
            .map_err(|error| error.executor_rejection())
    }

    fn validate_completion(
        &self,
        request: &SubmitAttemptRequest,
        observation: ObservationId,
    ) -> Result<(), CompletionValidationFailure> {
        self.repository
            .validate_executor_completion_with_profile(request, observation, &self.profile)
            .map_err(completion_validation_failure)?;
        self.validate_scenario(request)
            .map_err(|_| CompletionValidationFailure::Incompatible)
    }

    fn validate_completion_artifacts(
        &self,
        request: &SubmitAttemptRequest,
        observation: ObservationId,
        finding_candidate: Option<FindingCandidateBundleId>,
    ) -> Result<(), CompletionValidationFailure> {
        self.repository
            .validate_executor_completion_artifacts_with_profile(
                request,
                observation,
                finding_candidate,
                &self.profile,
            )
            .map_err(completion_validation_failure)?;
        self.validate_scenario(request)
            .map_err(|_| CompletionValidationFailure::Incompatible)
    }

    fn validate_retained_completion(
        &self,
        lineage: CampaignLineageId,
        attempt: AttemptId,
        observation: ObservationId,
        finding_candidate: Option<FindingCandidateBundleId>,
    ) -> Result<(), CompletionValidationFailure> {
        self.repository
            .validate_retained_executor_completion_with_profile(
                lineage,
                attempt,
                observation,
                finding_candidate,
                &self.profile,
            )
            .map_err(completion_validation_failure)?;
        self.validate_lineage_scenario(lineage)
            .map_err(|_| CompletionValidationFailure::Incompatible)
    }
}

fn completion_validation_failure(error: CampaignRepositoryError) -> CompletionValidationFailure {
    match error.executor_rejection() {
        ExecutorRejection::UnavailableInput => CompletionValidationFailure::UnavailableInput,
        ExecutorRejection::Unauthorized => CompletionValidationFailure::Unauthorized,
        ExecutorRejection::Incompatible
        | ExecutorRejection::Backpressure
        | ExecutorRejection::ConflictingAssignment
        | ExecutorRejection::TerminalFailure => CompletionValidationFailure::Incompatible,
    }
}
