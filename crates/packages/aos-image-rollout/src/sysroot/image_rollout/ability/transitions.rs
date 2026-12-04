//! Health assessment, hold/withdraw/retire transitions, and generation authentication.

use super::*;

impl NativeImageRolloutBackend {
    /// Records the health hook's checked result after candidate activation resumes.
    ///
    /// Final firmware blessing remains in `aos-image-boot-commit`, after
    /// activation publishes its complete transaction evidence. The provider
    /// record makes recovery independent of later changes to the health hook.
    ///
    /// # Errors
    ///
    /// Returns an error while the candidate has not booted, when physical image
    /// state differs from the request, or when the result conflicts with an
    /// already recorded assessment.
    pub(crate) fn record_health(
        &self,
        request: &ImageRolloutRequest,
        healthy: bool,
    ) -> Result<AbilityRolloutState> {
        let mut state = self.require_state(request)?;
        let outcome = if healthy {
            AbilityRolloutOutcome::CandidateHealthy
        } else {
            AbilityRolloutOutcome::CandidateUnhealthy
        };
        if let Some(recorded) = state.outcome {
            ensure!(
                recorded == outcome,
                "health hook result changed after publication"
            );
            return self.health_assessment(request);
        }
        ensure!(
            state.phase == AbilityRolloutPhase::CandidateBooted
                && self.observe(request)? == PhysicalRolloutObservation::CandidateBooted,
            "rollout candidate is not ready for health assessment"
        );
        let images = self.authenticate_pair(request)?;
        ensure!(
            images
                .active_rollout
                .as_ref()
                .is_some_and(|rollout| rollout.status == ImageRolloutStatus::CandidateBooted),
            "rollout candidate is already withdrawing"
        );
        self.authenticate_retention(request)?;
        state.outcome = Some(outcome);
        self.write_state(&state)?;
        Ok(state)
    }

    /// Reauthenticates a previously published health-hook result.
    ///
    /// # Errors
    ///
    /// Returns an error when no provisional result exists or physical state no
    /// longer agrees with the checked rollout branch.
    pub(crate) fn health_assessment(
        &self,
        request: &ImageRolloutRequest,
    ) -> Result<AbilityRolloutState> {
        let state = self.require_state(request)?;
        let physical = self.observe(request)?;
        let valid = matches!(
            (state.phase, state.outcome, physical),
            (
                AbilityRolloutPhase::CandidateBooted,
                Some(
                    AbilityRolloutOutcome::CandidateHealthy
                        | AbilityRolloutOutcome::CandidateUnhealthy
                ),
                PhysicalRolloutObservation::CandidateBooted,
            ) | (
                AbilityRolloutPhase::CandidateBooted,
                Some(AbilityRolloutOutcome::CandidateUnhealthy),
                PhysicalRolloutObservation::FallbackPendingCommit,
            ) | (
                AbilityRolloutPhase::HealthyRetained,
                Some(AbilityRolloutOutcome::CandidateHealthy),
                PhysicalRolloutObservation::CandidateBooted | PhysicalRolloutObservation::Healthy,
            ) | (
                AbilityRolloutPhase::FallbackRetained,
                Some(AbilityRolloutOutcome::PredecessorFallback),
                PhysicalRolloutObservation::FallbackPendingCommit
                    | PhysicalRolloutObservation::Fallback,
            )
        );
        ensure!(valid, "rollout health assessment is not durable");
        self.authenticate_retention(request)?;
        Ok(state)
    }

    /// Returns a published health assessment without inventing missing evidence.
    ///
    /// # Errors
    ///
    /// Returns an error when provider state is malformed or a published result
    /// disagrees with the physical rollout.
    pub(crate) fn health_assessment_if_recorded(
        &self,
        request: &ImageRolloutRequest,
    ) -> Result<Option<AbilityRolloutState>> {
        let state = self.require_state(request)?;
        if state.outcome.is_none() {
            return Ok(None);
        }
        self.health_assessment(request).map(Some)
    }

    /// Completes the transaction after a terminal outcome has a durable lease.
    ///
    /// # Errors
    ///
    /// Returns an error until authenticated health or fallback is terminal, or
    /// when reconciliation fails.
    pub(crate) fn hold(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let mut state = self.health_assessment(request)?;
        match state.outcome {
            Some(AbilityRolloutOutcome::CandidateHealthy) => {
                state.phase = AbilityRolloutPhase::HealthyRetained;
            }
            Some(AbilityRolloutOutcome::PredecessorFallback) => {
                ensure!(
                    state.phase == AbilityRolloutPhase::FallbackRetained,
                    "fallback hold precedes durable withdrawal"
                );
            }
            Some(AbilityRolloutOutcome::CandidateUnhealthy) | None => {
                bail!("unhealthy candidate has not completed withdrawal")
            }
        }
        self.authenticate_retention(request)?;
        self.write_state(&state)?;
        Ok(state)
    }

    /// Completes fallback withdrawal only after the predecessor is authoritative.
    ///
    /// # Errors
    ///
    /// Returns an error until authenticated fallback is terminal, or when
    /// reconciliation fails.
    pub(crate) fn withdraw(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let mut state = self.health_assessment(request)?;
        match self.observe(request)? {
            PhysicalRolloutObservation::CandidateBooted => {
                ensure!(
                    state.phase == AbilityRolloutPhase::CandidateBooted
                        && state.outcome == Some(AbilityRolloutOutcome::CandidateUnhealthy),
                    "candidate withdrawal lacks failed health evidence"
                );
                self.mark_candidate_health_failed(request, &state)?;
            }
            PhysicalRolloutObservation::FallbackPendingCommit
            | PhysicalRolloutObservation::Fallback => {
                ensure!(
                    matches!(
                        state.outcome,
                        Some(AbilityRolloutOutcome::CandidateUnhealthy)
                            | Some(AbilityRolloutOutcome::PredecessorFallback)
                    ),
                    "fallback lacks failed candidate health evidence"
                );
                state.phase = AbilityRolloutPhase::FallbackRetained;
                state.outcome = Some(AbilityRolloutOutcome::PredecessorFallback);
                self.write_state(&state)?;
            }
            PhysicalRolloutObservation::AwaitingBoot | PhysicalRolloutObservation::Healthy => {
                bail!("candidate traffic remains admitted or fallback is unproven")
            }
        }
        self.authenticate_retention(request)?;
        Ok(state)
    }

    pub(super) fn observe_withdrawal(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let state = self.health_assessment(request)?;
        ensure!(
            state.phase == AbilityRolloutPhase::FallbackRetained
                && state.outcome == Some(AbilityRolloutOutcome::PredecessorFallback),
            "rollout withdrawal postcondition is not durable"
        );
        Ok(state)
    }

    pub(super) fn observe_hold(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let state = self.health_assessment(request)?;
        ensure!(
            matches!(
                (state.phase, state.outcome),
                (
                    AbilityRolloutPhase::HealthyRetained,
                    Some(AbilityRolloutOutcome::CandidateHealthy)
                ) | (
                    AbilityRolloutPhase::FallbackRetained,
                    Some(AbilityRolloutOutcome::PredecessorFallback)
                )
            ),
            "rollout hold postcondition is not durable"
        );
        Ok(state)
    }

    pub(super) fn mark_candidate_health_failed(
        &self,
        request: &ImageRolloutRequest,
        state: &AbilityRolloutState,
    ) -> Result<()> {
        let mut images = self.authenticate_pair(request)?;
        let rollout = images
            .active_rollout
            .as_mut()
            .context("candidate withdrawal has no active rollout")?;
        ensure!(
            rollout.candidate == state.candidate_generation
                && rollout.prior == state.predecessor_generation
                && rollout.state_version == request.candidate.state_format
                && matches!(
                    rollout.status,
                    ImageRolloutStatus::CandidateBooted | ImageRolloutStatus::HealthFailed
                ),
            "candidate withdrawal differs from checked rollout state"
        );
        rollout.status = ImageRolloutStatus::HealthFailed;
        let bytes = serde_json::to_vec_pretty(&images)?;
        write_atomic_durable(
            &self.image_profile.join(crate::sysroot::IMAGE_STATE_FILE),
            &bytes,
        )?;
        Ok(())
    }

    /// Removes an expired lease during a separately admitted current transition.
    ///
    /// # Errors
    ///
    /// Returns an error before expiry, for nonterminal or stale state, or when
    /// inactive roots and the provider artifact lease cannot be removed durably.
    pub(crate) fn retire(
        &self,
        request: &ImageRolloutRequest,
        now_millis: u64,
    ) -> Result<AbilityRolloutState> {
        ensure!(
            now_millis >= request.retention_expires_at_millis,
            "rollout retention lease has not expired"
        );
        let mut state = self.require_state(request)?;
        ensure!(
            matches!(
                state.phase,
                AbilityRolloutPhase::Selected
                    | AbilityRolloutPhase::HealthyRetained
                    | AbilityRolloutPhase::FallbackRetained
                    | AbilityRolloutPhase::Retiring
            ),
            "only a terminal rollout lease can retire"
        );
        let expected_active = match state.outcome {
            None if matches!(
                state.phase,
                AbilityRolloutPhase::Selected | AbilityRolloutPhase::Retiring
            ) && request.candidate.executor == request.predecessor.executor =>
            {
                "candidate"
            }
            Some(AbilityRolloutOutcome::CandidateHealthy)
                if matches!(
                    state.phase,
                    AbilityRolloutPhase::HealthyRetained | AbilityRolloutPhase::Retiring
                ) =>
            {
                "candidate"
            }
            Some(AbilityRolloutOutcome::PredecessorFallback)
                if matches!(
                    state.phase,
                    AbilityRolloutPhase::FallbackRetained | AbilityRolloutPhase::Retiring
                ) =>
            {
                "predecessor"
            }
            _ => bail!("terminal rollout state has no matching authenticated outcome"),
        };
        let images = self.authenticate_pair(request)?;
        self.authenticate_terminal_outcome(request, &state)?;
        let running = images
            .running_generation()
            .context("image state has no running generation")?;
        let running_identity = if image_matches(running, &request.candidate) {
            "candidate"
        } else if image_matches(running, &request.predecessor) {
            "predecessor"
        } else {
            bail!("current active image is outside the retained rollout pair")
        };
        ensure!(
            running_identity == expected_active,
            "terminal rollout outcome differs from the active image"
        );
        self.authenticate_ordinary_image_roots(running)?;

        let directory = self.execution_directory(request)?;
        if state.phase != AbilityRolloutPhase::Retiring {
            self.authenticate_retention(request)?;
            state.phase = AbilityRolloutPhase::Retiring;
            self.write_state(&state)?;
        }
        for identity in ["candidate", "predecessor"] {
            for suffix in ["toplevel", "executor"] {
                remove_file_durable(&directory.join(format!("{identity}-{suffix}")))?;
            }
        }
        state.phase = AbilityRolloutPhase::Retired;
        self.write_state(&state)?;
        Ok(state)
    }

    pub(super) fn project_physical_observation(
        &self,
        request: &ImageRolloutRequest,
        mut state: AbilityRolloutState,
    ) -> Result<AbilityRolloutState> {
        let (phase, outcome) = match self.observe(request)? {
            PhysicalRolloutObservation::AwaitingBoot => {
                ensure!(
                    state.outcome.is_none(),
                    "health evidence precedes candidate boot"
                );
                (AbilityRolloutPhase::Selected, None)
            }
            PhysicalRolloutObservation::CandidateBooted => {
                (AbilityRolloutPhase::CandidateBooted, state.outcome)
            }
            PhysicalRolloutObservation::Healthy => (
                AbilityRolloutPhase::HealthyRetained,
                Some(AbilityRolloutOutcome::CandidateHealthy),
            ),
            PhysicalRolloutObservation::FallbackPendingCommit
            | PhysicalRolloutObservation::Fallback => (
                AbilityRolloutPhase::FallbackRetained,
                Some(AbilityRolloutOutcome::PredecessorFallback),
            ),
        };
        state.phase = phase;
        state.outcome = outcome;
        Ok(state)
    }

    pub(super) fn authenticate_state_generations(
        &self,
        state: &AbilityRolloutState,
        images: &ImageGenerationState,
    ) -> Result<()> {
        let predecessor = unique_image(images, &state.request.predecessor, "predecessor")?;
        let candidate = unique_image(images, &state.request.candidate, "candidate")?;
        ensure!(
            state.predecessor_generation == predecessor.number
                && state.candidate_generation == candidate.number
                && predecessor.number != candidate.number,
            "durable rollout generations differ from authenticated images"
        );
        ensure!(
            state.phase == AbilityRolloutPhase::Retired
                || images.running == predecessor.number
                || images.running == candidate.number,
            "current active image is outside the retained rollout pair"
        );
        Ok(())
    }

    pub(super) fn authenticate_retention(&self, request: &ImageRolloutRequest) -> Result<()> {
        let directory = self.execution_directory(request)?;
        for (name, target) in [
            (
                "predecessor-toplevel",
                request.predecessor.toplevel.as_str(),
            ),
            (
                "predecessor-executor",
                request.predecessor.executor.as_str(),
            ),
            ("candidate-toplevel", request.candidate.toplevel.as_str()),
            ("candidate-executor", request.candidate.executor.as_str()),
        ] {
            require_exact_root(&directory.join(name), target)?;
        }
        Ok(())
    }

    pub(super) fn authenticate_terminal_outcome(
        &self,
        request: &ImageRolloutRequest,
        state: &AbilityRolloutState,
    ) -> Result<()> {
        // A final retired receipt remains historical proof when later images run.
        // Active and retiring leases still require the original physical outcome.
        if state.phase == AbilityRolloutPhase::Retired {
            return Ok(());
        }
        if state.outcome.is_none() {
            let images = self.authenticate_pair(request)?;
            ensure!(
                request.candidate.executor == request.predecessor.executor
                    && images.pending.is_none()
                    && images.active_rollout.is_none()
                    && images.running == state.candidate_generation,
                "ordinary image selection has not completed authenticated boot"
            );
            return Ok(());
        }
        let expected = match self.observe_terminal_outcome(request)? {
            PhysicalRolloutObservation::Healthy => AbilityRolloutOutcome::CandidateHealthy,
            PhysicalRolloutObservation::Fallback => AbilityRolloutOutcome::PredecessorFallback,
            _ => bail!("physical rollout outcome is not terminal"),
        };
        ensure!(
            state.outcome == Some(expected),
            "durable terminal outcome differs from physical image state"
        );
        Ok(())
    }

    pub(super) fn authenticate_retirement(
        &self,
        request: &ImageRolloutRequest,
        images: &ImageGenerationState,
    ) -> Result<()> {
        let running = images
            .running_generation()
            .context("image state has no running generation")?;
        self.authenticate_ordinary_image_roots(running)?;

        let directory = self.execution_directory(request)?;
        for identity in ["candidate", "predecessor"] {
            for suffix in ["toplevel", "executor"] {
                ensure!(
                    fs::symlink_metadata(directory.join(format!("{identity}-{suffix}")))
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                    "retired rollout-specific root is still present"
                );
            }
        }
        Ok(())
    }

    pub(super) fn authenticate_ordinary_image_roots(&self, image: &ImageGeneration) -> Result<()> {
        let directory = self
            .image_profile
            .join(format!("image-gen-{}", image.number));
        require_exact_root(&directory.join("toplevel"), &image.toplevel)?;
        require_exact_root(
            &directory.join("native-executor"),
            &image.native_executor_ref,
        )?;
        require_exact_root(
            &directory.join("boot-artifact-contract"),
            &image.boot_artifact_contract,
        )?;
        require_exact_root(
            &directory.join("module-library"),
            &image.module_library.store_path,
        )?;
        require_exact_root(
            &directory.join("evaluation-descriptor"),
            &image.evaluation_descriptor,
        )
    }

    pub(super) fn image_mutation_lock(&self) -> Result<fs::File> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(self.image_profile.join("candidate-stage.lock"))?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .context("another physical image mutation is active")?;
        Ok(lock)
    }

    pub(super) fn authenticate_pair(&self, request: &ImageRolloutRequest) -> Result<ImageGenerationState> {
        ensure!(
            !request.candidate.state_format.is_empty()
                && request.candidate.state_format == request.predecessor.state_format,
            "rollout images have incompatible state formats"
        );
        let images = load_image_generation_state_pub(&self.image_profile)?;
        unique_image(&images, &request.predecessor, "predecessor")?;
        unique_image(&images, &request.candidate, "candidate")?;
        Ok(images)
    }

    pub(crate) fn execution_directory(&self, request: &ImageRolloutRequest) -> Result<PathBuf> {
        let digest = Sha256Digest::of_canonical(EXECUTION_SCHEMA, request)?;
        Ok(self
            .image_profile
            .join(EXECUTION_DIRECTORY)
            .join(digest.to_string().replace(':', "-")))
    }

    pub(super) fn require_state(&self, request: &ImageRolloutRequest) -> Result<AbilityRolloutState> {
        let path = self.execution_directory(request)?.join("state.json");
        let state: AbilityRolloutState = serde_json::from_slice(
            &read_regular_bounded(&path, 1024 * 1024)
                .with_context(|| format!("reading {}", path.display()))?,
        )?;
        ensure!(
            state.schema == EXECUTION_SCHEMA && state.request == *request,
            "durable rollout state differs from checked request"
        );
        Ok(state)
    }

    pub(super) fn write_state(&self, state: &AbilityRolloutState) -> Result<()> {
        let directory = self.execution_directory(&state.request)?;
        ensure_private_directory(&self.image_profile.join(EXECUTION_DIRECTORY))?;
        ensure_private_directory(&directory)?;
        cleanup_stale_temporaries(&directory, is_execution_temporary)?;
        write_atomic_regular(
            &directory.join("state.json"),
            &serde_json::to_vec_pretty(state)?,
            true,
        )
    }
}
