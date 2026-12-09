//! Checkpoint-closure, replay-evidence, and observation-source resume validation.

use std::collections::BTreeMap;

use crucible_control_api::lifecycle::{
    LifecycleApiError, RESUME_REPLAY_CLOSURE_MAX_BYTES, ResumeReplayClosure, ResumeSessionRequest,
    resume_observation_source_identity, resume_replay_closure_identity,
};
use crucible_engine::{
    Checkpoint, CheckpointKind, Configuration, Decision, ScenarioDefForm, Schedule, VirtualTime,
};
use thiserror::Error;

use super::runtime_actor::resume_checkpoint_error;

/// Reports a replay-closure rejection at the lifecycle component boundary.
///
/// The API boundary owns the stable diagnostic carried by this error. Validators
/// convert model-specific errors when crossing the boundary so those error types
/// remain outside this crate's public contract. Callers identify the rejection by
/// this type and do not need to parse its diagnostic text.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{message}")]
pub struct ResumeReplayClosureValidationError {
    pub(super) message: String,
}

impl ResumeReplayClosureValidationError {
    /// Creates a replay-closure rejection with stable diagnostic text.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Returns the stable replay-closure validation diagnostic.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Callback that authenticates campaign replay evidence for one exact resume source.
pub type ResumeReplayClosureValidator = Box<
    dyn Fn(
            &ScenarioDefForm,
            &Configuration,
            &Checkpoint,
            &ResumeReplayClosure,
        ) -> Result<(), ResumeReplayClosureValidationError>
        + Send
        + Sync,
>;

pub(super) fn validate_resume_replay_closure_binding(
    request: &ResumeSessionRequest,
) -> Result<(), LifecycleApiError> {
    let Some(closure) = request.replay_closure.as_ref() else {
        return Ok(());
    };
    let expected = resume_replay_closure_identity(
        &request.scenario,
        &request.schedule,
        &request.checkpoint,
        closure.schema_version(),
        closure.payload(),
    );
    if closure.identity() != expected {
        return Err(LifecycleApiError::ResumeReplayClosure {
            message: String::from(
                "campaign replay closure identity does not bind the exact resume source",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_resume_observation_source_binding(
    request: &ResumeSessionRequest,
) -> Result<(), LifecycleApiError> {
    let source = &request.observation_source;
    let expected = resume_observation_source_identity(
        &request.scenario,
        &request.schedule,
        &request.checkpoint,
        source.schema_version(),
        source.proof(),
        source.evidence(),
    );
    if source.identity() != expected {
        return Err(LifecycleApiError::ResumeObservationSource {
            message: String::from(
                "portable observation source identity does not bind the exact resume source",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_resume_replay_closure_presence(
    schedule: &Schedule,
    closure: Option<&ResumeReplayClosure>,
    has_validator: bool,
) -> Result<(), LifecycleApiError> {
    let requires_closure = has_validator
        || schedule
            .decisions()
            .iter()
            .any(|decision| matches!(decision, Decision::Selection(_)));
    let Some(closure) = closure else {
        return if requires_closure {
            Err(LifecycleApiError::ResumeReplayClosure {
                message: String::from(
                    "campaign-owned or typed-selection resume requires authenticated replay evidence",
                ),
            })
        } else {
            Ok(())
        };
    };
    if closure.payload_len() > RESUME_REPLAY_CLOSURE_MAX_BYTES {
        return Err(LifecycleApiError::ResumeReplayClosure {
            message: format!(
                "campaign replay closure has {} bytes, maximum is {RESUME_REPLAY_CLOSURE_MAX_BYTES}",
                closure.payload_len()
            ),
        });
    }
    if !has_validator {
        return Err(LifecycleApiError::ResumeReplayClosure {
            message: String::from(
                "this session owner cannot authenticate campaign replay evidence",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_resume_checkpoint_closure(
    configuration: &Configuration,
    checkpoint: &Checkpoint,
) -> Result<(), LifecycleApiError> {
    let configuration_id = configuration.id();
    if checkpoint.id != configuration_id {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: format!(
                "checkpoint id {} did not match configuration {}",
                checkpoint.id.to_hex(),
                configuration_id.to_hex()
            ),
        });
    }
    if checkpoint.configuration != configuration_id {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: format!(
                "checkpoint configuration {} did not match reconstructed configuration {}",
                checkpoint.configuration.to_hex(),
                configuration_id.to_hex()
            ),
        });
    }
    if checkpoint.scenario_ref != configuration.def.id() {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: format!(
                "checkpoint scenario {} did not match supplied scenario {}",
                checkpoint.scenario_ref.to_hex(),
                configuration.def.id().to_hex()
            ),
        });
    }
    if checkpoint.kind != CheckpointKind::Fat {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: String::from("resume checkpoint must contain fat materialized state"),
        });
    }
    if configuration.is_genesis() {
        let baked = Checkpoint::from_recorded_configuration(
            configuration,
            None,
            VirtualTime::default(),
            BTreeMap::new(),
            CheckpointKind::Fat,
            BTreeMap::new(),
        )
        .map_err(resume_checkpoint_error)?;
        // A restored graph has one checkpoint slot per configuration id, so
        // replacing its baked root with runtime-only material would erase the
        // true zero-time genesis.
        let requires_baked_genesis = checkpoint.execution_closure.is_none()
            && checkpoint.virtual_time == VirtualTime::default();
        if requires_baked_genesis && checkpoint != &baked {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from(
                    "genesis checkpoint material did not match the baked genesis checkpoint",
                ),
            });
        }
    }

    let parent = if configuration.schedule.is_empty() {
        None
    } else {
        let prefix = configuration
            .schedule
            .prefix(configuration.schedule.len().saturating_sub(1))
            .map_err(|error| LifecycleApiError::ResumeCheckpoint {
                message: error.to_string(),
            })?;
        Some(Configuration {
            def: configuration.def.clone(),
            schedule: prefix,
        })
    };
    let expected = Checkpoint::from_recorded_configuration(
        configuration,
        parent.as_ref(),
        checkpoint.virtual_time,
        checkpoint.node_icounts.clone(),
        checkpoint.kind,
        checkpoint.node_blobs.clone(),
    )
    .map_err(resume_checkpoint_error)?;
    if checkpoint.parent != expected.parent {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: format!(
                "checkpoint parent {:?} did not match expected {:?}",
                checkpoint.parent, expected.parent
            ),
        });
    }
    if checkpoint.schedule_delta != expected.schedule_delta {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: String::from("checkpoint schedule delta did not match supplied schedule"),
        });
    }
    Ok(())
}
