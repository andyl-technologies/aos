//! Native provider backend for checked single-host image rollout operations.
//!
//! The ordinary ability runtime owns intent, completion, cancellation, and
//! recovery. This backend owns only the physical sysroot effects. It always
//! reauthenticates the exact image pair against `ImageGenerationState`, then
//! uses the existing transition-intent and rollout record for selection.

use std::fs;
use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use serde::{Deserialize, Serialize};

use aos_package_manager::types::{ImageGeneration, ImageGenerationState, ImageRolloutStatus};

use super::{ImageRolloutRequest, MAX_RETENTION_MILLIS, RolloutImageIdentity};
use super::{qualified_rollout_record, validate_active_rollout_selection};
use crate::sysroot::{
    load_image_generation_state_pub, record_pending_image_selection, remove_file_durable,
    sync_directory, write_atomic_durable,
};

const EXECUTION_SCHEMA: &str = "aos.ability.native-image-rollout-state/v1";
const EXECUTION_DIRECTORY: &str = "ability-rollouts";

/// Describes durable progress through the native image provider backend.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum AbilityRolloutPhase {
    /// Both exact images have durable store and provider retention roots.
    Retained,
    /// The candidate's provider-owned boot artifacts are authenticated.
    Prepared,
    /// Current workloads have completed the configured drain.
    Drained,
    /// The candidate is the durable next-boot selection.
    Selected,
    /// The authenticated candidate booted and awaits terminal health.
    CandidateBooted,
    /// Candidate health succeeded while both images remain retained.
    HealthyRetained,
    /// The predecessor regained authority while both images remain retained.
    FallbackRetained,
    /// Retirement was admitted and is durably removing rollout-specific roots.
    Retiring,
    /// The later transition removed the inactive image's expired lease.
    Retired,
}

/// Preserves the authenticated terminal branch after its lease is retired.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum AbilityRolloutOutcome {
    /// The candidate remains active after successful health evaluation.
    CandidateHealthy,
    /// The candidate failed health and must return authority to the predecessor.
    CandidateUnhealthy,
    /// The predecessor remains active after candidate boot or health failure.
    PredecessorFallback,
}

/// Records the provider-owned projection of an ordinary checked transaction.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AbilityRolloutState {
    /// Identifies the durable provider-state schema.
    pub(crate) schema: String,
    /// Retains the exact checked rollout request.
    pub(crate) request: ImageRolloutRequest,
    /// Identifies the retained predecessor generation.
    pub(crate) predecessor_generation: u32,
    /// Identifies the prepared candidate generation.
    pub(crate) candidate_generation: u32,
    /// Records the last durably completed physical phase.
    pub(crate) phase: AbilityRolloutPhase,
    /// Preserves the terminal active image and health branch through retirement.
    pub(crate) outcome: Option<AbilityRolloutOutcome>,
}

/// Reports the physical image outcome used during reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PhysicalRolloutObservation {
    /// Selection is durable but no member of the pair has booted from it yet.
    AwaitingBoot,
    /// The candidate booted and awaits terminal health assessment.
    CandidateBooted,
    /// Candidate health succeeded and the physical rollout finalized.
    Healthy,
    /// The predecessor booted after failure, before boot commit finalized it.
    FallbackPendingCommit,
    /// The retained predecessor regained authority after candidate failure.
    Fallback,
}

/// Applies checked rollout effects to the existing image backend.
#[derive(Clone, Debug)]
pub(crate) struct NativeImageRolloutBackend {
    image_profile: PathBuf,
}

impl NativeImageRolloutBackend {
    /// Constructs a backend over one image profile.
    pub(crate) fn new(image_profile: impl Into<PathBuf>) -> Self {
        Self {
            image_profile: image_profile.into(),
        }
    }

    /// Reauthenticates the physical rollout prerequisite before runtime intent.
    ///
    /// # Errors
    ///
    /// Returns an error when the request, image pair, active image, durable
    /// provider state, or retention deadline differs from current authority.
    pub(crate) fn preflight_operation(
        &self,
        request: &ImageRolloutRequest,
        method: &str,
        now_millis: u64,
    ) -> Result<()> {
        let images = self.authenticate_pair(request)?;
        let predecessor = unique_image(&images, &request.predecessor, "predecessor")?;
        let candidate = unique_image(&images, &request.candidate, "candidate")?;
        let state_path = self.execution_directory(request)?.join("state.json");
        let has_state = state_path.is_file();
        if method == "retain" && !has_state {
            ensure!(
                predecessor.number == images.running && images.active_rollout.is_none(),
                "rollout predecessor is stale or another rollout is active"
            );
            ensure!(
                matches!(
                    request.retention_expires_at_millis.checked_sub(now_millis),
                    Some(1..=MAX_RETENTION_MILLIS)
                ),
                "rollout retention window is invalid"
            );
            return Ok(());
        }

        let state = self.require_state(request)?;
        ensure!(
            state.predecessor_generation == predecessor.number
                && state.candidate_generation == candidate.number,
            "durable rollout generations differ from authenticated images"
        );
        ensure!(
            images.running == predecessor.number || images.running == candidate.number,
            "current active image is outside the retained rollout pair"
        );
        if method == "retire" {
            ensure!(
                now_millis >= request.retention_expires_at_millis,
                "rollout retention lease has not expired"
            );
            self.authenticate_terminal_outcome(request, &state)?;
        }
        Ok(())
    }

    /// Installs both store roots and a durable provider record before mutation.
    ///
    /// # Errors
    ///
    /// Returns an error when image identity is stale or retention roots and
    /// provider state cannot be written durably.
    pub(crate) fn retain(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let images = self.authenticate_pair(request)?;
        let predecessor = unique_image(&images, &request.predecessor, "predecessor")?;
        let candidate = unique_image(&images, &request.candidate, "candidate")?;
        ensure!(
            predecessor.number == images.running,
            "rollout predecessor is stale"
        );

        let directory = self.execution_directory(request)?;
        ensure_private_directory(&self.image_profile.join(EXECUTION_DIRECTORY))?;
        ensure_private_directory(&directory)?;
        cleanup_stale_temporaries(&directory, is_execution_temporary)?;
        // `/var/lib/profiles` is bind-mounted beneath Nix's real gcroots
        // directory, so these exact closure links are recursively collected as
        // durable roots rather than ordinary application symlinks.
        install_exact_root(
            &directory.join("predecessor-toplevel"),
            &request.predecessor.toplevel,
        )?;
        install_exact_root(
            &directory.join("predecessor-executor"),
            &request.predecessor.executor,
        )?;
        install_exact_root(
            &directory.join("candidate-toplevel"),
            &request.candidate.toplevel,
        )?;
        install_exact_root(
            &directory.join("candidate-executor"),
            &request.candidate.executor,
        )?;
        let state = AbilityRolloutState {
            schema: EXECUTION_SCHEMA.to_string(),
            request: request.clone(),
            predecessor_generation: predecessor.number,
            candidate_generation: candidate.number,
            phase: AbilityRolloutPhase::Retained,
            outcome: None,
        };
        self.write_state(&state)?;
        Ok(state)
    }

    /// Authenticates the inactive candidate as physically prepared.
    ///
    /// # Errors
    ///
    /// Returns an error when retention has not completed, another image is
    /// pending, identity changed, or the prepared phase cannot be persisted.
    pub(crate) fn prepare(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let mut state = self.require_state(request)?;
        ensure!(
            matches!(
                state.phase,
                AbilityRolloutPhase::Retained | AbilityRolloutPhase::Prepared
            ),
            "candidate preparation is out of order"
        );
        let images = self.authenticate_pair(request)?;
        ensure!(
            images.pending.is_none() || images.pending == Some(state.candidate_generation),
            "another image is already pending"
        );
        state.phase = AbilityRolloutPhase::Prepared;
        self.write_state(&state)?;
        Ok(state)
    }

    /// Records that checked orchestration has completed candidate preparation.
    ///
    /// # Errors
    ///
    /// Returns an error when preparation has not completed, identity changed,
    /// or the drained phase cannot be persisted.
    pub(crate) fn drain(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let mut state = self.require_state(request)?;
        if state.phase == AbilityRolloutPhase::Drained {
            return Ok(state);
        }
        ensure!(
            state.phase == AbilityRolloutPhase::Prepared,
            "drain is out of order"
        );
        self.authenticate_pair(request)?;
        state.phase = AbilityRolloutPhase::Drained;
        self.write_state(&state)?;
        Ok(state)
    }

    /// Uses the existing durable image-transition intent to select the candidate.
    ///
    /// # Errors
    ///
    /// Returns an error when drain has not completed, physical identity or
    /// rollout state changed, boot selection fails, or state cannot persist.
    pub(crate) fn select(
        &self,
        request: &ImageRolloutRequest,
        _entry_id: &str,
    ) -> Result<AbilityRolloutState> {
        let _image_lock = self.image_mutation_lock()?;
        let mut execution = self.require_state(request)?;
        if execution.phase == AbilityRolloutPhase::Selected {
            return Ok(execution);
        }
        ensure!(
            execution.phase == AbilityRolloutPhase::Drained,
            "selection is out of order"
        );

        let mut images = self.authenticate_pair(request)?;
        let rollout = qualified_rollout_record(
            &images,
            execution.candidate_generation,
            &request.candidate.state_format,
        )?;
        record_pending_image_selection(
            &self.image_profile,
            &mut images,
            execution.candidate_generation,
            rollout,
        )?;
        execution.phase = AbilityRolloutPhase::Selected;
        self.write_state(&execution)?;
        Ok(execution)
    }

    /// Selects an admitted ordinary candidate after durable preparation.
    ///
    /// # Errors
    /// Returns an error for changed executor identity, an unprepared candidate,
    /// conflicting image intent, or failure to durably publish the selection.
    pub(crate) fn select_unqualified(
        &self,
        request: &ImageRolloutRequest,
    ) -> Result<AbilityRolloutState> {
        let _image_lock = self.image_mutation_lock()?;
        let mut execution = self.require_state(request)?;
        if execution.phase == AbilityRolloutPhase::Selected {
            return Ok(execution);
        }
        ensure!(
            execution.phase == AbilityRolloutPhase::Prepared,
            "ordinary selection is not prepared"
        );
        ensure!(
            request.predecessor.executor == request.candidate.executor,
            "executor replacement requires qualified rollout"
        );
        let mut images = self.authenticate_pair(request)?;
        crate::sysroot::record_pending_unqualified_image_selection(
            &self.image_profile,
            &mut images,
            execution.candidate_generation,
        )?;
        execution.phase = AbilityRolloutPhase::Selected;
        self.write_state(&execution)?;
        Ok(execution)
    }

    /// Reauthenticates durable sysroot state after a crash or reboot.
    ///
    /// # Errors
    ///
    /// Returns an error when provider state, image identity, or the physical
    /// active or terminal rollout record differs from the checked request.
    pub(crate) fn observe(
        &self,
        request: &ImageRolloutRequest,
    ) -> Result<PhysicalRolloutObservation> {
        let execution = self.require_state(request)?;
        let images = self.authenticate_pair(request)?;
        let matching = |rollout: &aos_package_manager::types::ImageRollout| {
            rollout.candidate == execution.candidate_generation
                && rollout.prior == execution.predecessor_generation
                && rollout.state_version == request.candidate.state_format
        };

        if let Some(active) = &images.active_rollout {
            ensure!(
                matching(active),
                "active rollout differs from checked identity"
            );
            if active.status == ImageRolloutStatus::Staged {
                validate_active_rollout_selection(&images, active, execution.candidate_generation)?;
            }
            return Ok(match active.status {
                ImageRolloutStatus::Staged => PhysicalRolloutObservation::AwaitingBoot,
                ImageRolloutStatus::CandidateBooted => {
                    ensure!(
                        images.running == execution.candidate_generation,
                        "active candidate status differs from the running image"
                    );
                    PhysicalRolloutObservation::CandidateBooted
                }
                ImageRolloutStatus::HealthFailed | ImageRolloutStatus::BootFailed => {
                    if images.running == execution.candidate_generation {
                        PhysicalRolloutObservation::CandidateBooted
                    } else {
                        ensure!(
                            images.running == execution.predecessor_generation,
                            "failed rollout status differs from the retained image pair"
                        );
                        PhysicalRolloutObservation::FallbackPendingCommit
                    }
                }
                ImageRolloutStatus::Succeeded => {
                    bail!("a successful rollout cannot remain active")
                }
            });
        }
        let terminal = images
            .last_rollout
            .as_ref()
            .filter(|rollout| matching(rollout))
            .context("physical image state has no matching active or terminal rollout")?;
        Ok(match terminal.status {
            ImageRolloutStatus::Succeeded => {
                ensure!(
                    images.running == execution.candidate_generation,
                    "successful rollout does not name the running candidate"
                );
                PhysicalRolloutObservation::Healthy
            }
            ImageRolloutStatus::HealthFailed | ImageRolloutStatus::BootFailed => {
                ensure!(
                    images.running == execution.predecessor_generation,
                    "failed rollout does not name the running predecessor"
                );
                PhysicalRolloutObservation::Fallback
            }
            _ => bail!("terminal rollout carries a nonterminal status"),
        })
    }

    /// Records an authenticated exhausted boot counter without claiming candidate health.
    ///
    /// The selected platform must have independently observed the exhausted
    /// candidate payload and the running predecessor before this mutation.
    ///
    /// # Errors
    ///
    /// Returns an error unless the exact retained pair remains selected with
    /// the predecessor running and no candidate health assessment recorded.
    pub(crate) fn record_boot_failure(&self, request: &ImageRolloutRequest) -> Result<()> {
        let mut state = self.require_state(request)?;
        let mut images = self.authenticate_pair(request)?;
        self.authenticate_retention(request)?;
        ensure!(
            state.phase == AbilityRolloutPhase::Selected
                && state.outcome.is_none()
                && images.running == state.predecessor_generation
                && images.pending == Some(state.candidate_generation),
            "exhausted boot observation differs from selected retained pair"
        );
        let rollout = images
            .active_rollout
            .as_mut()
            .context("exhausted boot has no active rollout")?;
        ensure!(
            rollout.candidate == state.candidate_generation
                && rollout.prior == state.predecessor_generation
                && rollout.state_version == request.candidate.state_format
                && matches!(
                    rollout.status,
                    ImageRolloutStatus::Staged | ImageRolloutStatus::CandidateBooted
                ),
            "boot failure would replace a different rollout or candidate health result"
        );
        rollout.status = ImageRolloutStatus::BootFailed;
        write_atomic_durable(
            &self.image_profile.join(crate::sysroot::IMAGE_STATE_FILE),
            &serde_json::to_vec_pretty(&images)?,
        )?;
        state.phase = AbilityRolloutPhase::FallbackRetained;
        state.outcome = Some(AbilityRolloutOutcome::PredecessorFallback);
        self.write_state(&state)
    }

    /// Requires a physically finalized rollout outcome.
    ///
    /// # Errors
    ///
    /// Returns an error while candidate success or predecessor fallback remains
    /// represented by an active rollout awaiting boot commit.
    pub(crate) fn observe_terminal_outcome(
        &self,
        request: &ImageRolloutRequest,
    ) -> Result<PhysicalRolloutObservation> {
        let observation = self.observe(request)?;
        ensure!(
            matches!(
                observation,
                PhysicalRolloutObservation::Healthy | PhysicalRolloutObservation::Fallback
            ),
            "rollout has not reached a physically finalized outcome"
        );
        Ok(observation)
    }

    /// Verifies provider evidence required before physical boot finalization.
    ///
    /// # Errors
    ///
    /// Returns an error unless the running member of the exact image pair has
    /// the corresponding retained, provider-owned terminal branch.
    pub(crate) fn verify_boot_commit(
        &self,
        request: &ImageRolloutRequest,
        running: u32,
    ) -> Result<()> {
        let state = self.require_state(request)?;
        let physical = self.observe(request)?;
        let expected = if running == state.candidate_generation {
            (
                AbilityRolloutPhase::HealthyRetained,
                AbilityRolloutOutcome::CandidateHealthy,
                PhysicalRolloutObservation::CandidateBooted,
            )
        } else if running == state.predecessor_generation {
            (
                AbilityRolloutPhase::FallbackRetained,
                AbilityRolloutOutcome::PredecessorFallback,
                PhysicalRolloutObservation::FallbackPendingCommit,
            )
        } else {
            bail!("running image is outside the checked rollout pair")
        };
        ensure!(
            (state.phase, state.outcome, physical) == (expected.0, Some(expected.1), expected.2),
            "provider health evidence does not authorize boot finalization"
        );
        self.authenticate_retention(request)?;
        Ok(())
    }

    /// Authenticates one method's durable postcondition without replaying it.
    ///
    /// This path is used for both reconciliation and cancellation. It may read
    /// physical image, lease, and provider state, but never writes provider
    /// state, changes boot selection, drains workloads, or requests a reboot.
    ///
    /// # Errors
    ///
    /// Returns an error when durable or physical state does not prove the
    /// method's postcondition under the exact checked image identity.
    pub(crate) fn observe_operation(
        &self,
        request: &ImageRolloutRequest,
        method: &str,
    ) -> Result<AbilityRolloutState> {
        let state = self.require_state(request)?;
        let images = self.authenticate_pair(request)?;
        self.authenticate_state_generations(&state, &images)?;

        match method {
            "retain" => {
                ensure!(
                    !matches!(
                        state.phase,
                        AbilityRolloutPhase::Retiring | AbilityRolloutPhase::Retired
                    ),
                    "retention postcondition is no longer present"
                );
                self.authenticate_retention(request)?;
                Ok(state)
            }
            "prepare" => {
                ensure!(
                    !matches!(
                        state.phase,
                        AbilityRolloutPhase::Retained
                            | AbilityRolloutPhase::Retiring
                            | AbilityRolloutPhase::Retired
                    ),
                    "candidate preparation postcondition is not durable"
                );
                self.authenticate_retention(request)?;
                Ok(state)
            }
            "drain" => {
                ensure!(
                    matches!(
                        state.phase,
                        AbilityRolloutPhase::Drained
                            | AbilityRolloutPhase::Selected
                            | AbilityRolloutPhase::CandidateBooted
                            | AbilityRolloutPhase::HealthyRetained
                            | AbilityRolloutPhase::FallbackRetained
                    ),
                    "drain postcondition is not durable"
                );
                self.authenticate_retention(request)?;
                Ok(state)
            }
            "select" | "observe-boot" => {
                let state = self.project_physical_observation(request, state)?;
                self.authenticate_retention(request)?;
                Ok(state)
            }
            "observe-health" => self.health_assessment(request),
            "withdraw" => self.observe_withdrawal(request),
            "hold" => self.observe_hold(request),
            "retire" => {
                ensure!(
                    state.phase == AbilityRolloutPhase::Retired,
                    "retirement postcondition is not durable"
                );
                self.authenticate_terminal_outcome(request, &state)?;
                self.authenticate_retirement(request, &images)?;
                Ok(state)
            }
            _ => bail!("unsupported rollout method"),
        }
    }

    /// Records the reconciled boot or terminal outcome in provider state.
    ///
    /// # Errors
    ///
    /// Returns an error when physical observation fails or the reconciled
    /// provider state cannot be written durably.
    pub(crate) fn reconcile(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let state = self.require_state(request)?;
        let state = self.project_physical_observation(request, state)?;
        self.write_state(&state)?;
        Ok(state)
    }

}

mod io_helpers;
mod transitions;
#[cfg(test)]
mod tests;

use io_helpers::*;
