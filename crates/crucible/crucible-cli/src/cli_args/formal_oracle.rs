//! Formal-oracle attachment, trace profile, and channel override CLI arguments.
//!
//! [`FormalOracleArgs`] is flattened into `crucible run`, `crucible search`,
//! `crucible debug`, `crucible replay`, `crucible campaign replay`, and
//! `crucible campaign debug`.
//! It resolves `--trace-profile`, repeatable `--trace-enable` (`CHAN[:CAP]`),
//! and repeatable `--trace-disable` (`CHAN`) into a validated
//! [`crucible_engine::TraceConfig`] while failing closed on malformed channel
//! specs, spawn failures, or unsatisfied oracle capability requirements.

use std::ffi::OsString;
use std::sync::{Mutex, PoisonError};

use super::*;

/// Environment variable overriding the `crucible-model` binary path used for
/// `--formal-model <MODEL>` sidecar spawning.
pub(crate) const CRUCIBLE_MODEL_ENV: &str = "CRUCIBLE_MODEL";

/// Sub-quantum formal oracle models automatically attached by
/// `--formal-resolution fault-boundary`.
pub(crate) const FAULT_BOUNDARY_FORMAL_MODELS: [&str; 4] = [
    "fault-engine",
    "rr-clock",
    "cpu-fault-slices",
    "accelerator",
];

/// Validation resolution level controlling which formal oracle layers are attached.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
pub(crate) enum FormalResolution {
    /// Validate event-level control, scheduler, and workload boundaries only.
    #[default]
    Event,
    /// Automatically attach sub-quantum fault-boundary and co-simulated accelerator oracles.
    #[value(name = "fault-boundary", alias = "fault_boundary")]
    FaultBoundary,
    /// Reserved for future instruction-level ISA-execution verification (Layers 4-5).
    Instruction,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum TraceProfileArg {
    /// Compute the minimal channel mask from attached oracles.
    #[default]
    Auto,
    /// Disable all formal trace channels.
    Off,
    /// Enable world and control-plane lifecycle channels.
    Lifecycle,
    /// Enable network workload observation channels.
    #[value(name = "workload-net", alias = "workload_net")]
    WorkloadNet,
    /// Enable storage workload observation channels.
    #[value(name = "workload-storage", alias = "workload_storage")]
    WorkloadStorage,
    /// Enable combined network and storage workload channels.
    #[value(name = "workload-full", alias = "workload_full")]
    WorkloadFull,
    /// Enable all engine-verification channels.
    #[value(name = "engine-verify", alias = "engine_verify")]
    EngineVerify,
    /// Enable every formal trace channel with full payload prefixes.
    #[value(name = "full-debug", alias = "full_debug")]
    FullDebug,
}

impl TraceProfileArg {
    pub(crate) const fn trace_profile(self) -> crucible_engine::TraceProfile {
        match self {
            Self::Auto => crucible_engine::TraceProfile::Auto,
            Self::Off => crucible_engine::TraceProfile::Off,
            Self::Lifecycle => crucible_engine::TraceProfile::Lifecycle,
            Self::WorkloadNet => crucible_engine::TraceProfile::WorkloadNet,
            Self::WorkloadStorage => crucible_engine::TraceProfile::WorkloadStorage,
            Self::WorkloadFull => crucible_engine::TraceProfile::WorkloadFull,
            Self::EngineVerify => crucible_engine::TraceProfile::EngineVerify,
            Self::FullDebug => crucible_engine::TraceProfile::FullDebug,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OracleModeArg {
    /// Record violations without halting execution.
    #[default]
    Observe,
    /// Pause immediately at the violating quantum boundary.
    Break,
    /// Abort immediately with a failing outcome and finding signature.
    #[value(name = "fail-closed", alias = "fail_closed")]
    FailClosed,
}

impl OracleModeArg {
    pub(crate) const fn oracle_mode(self) -> crucible_session::FormalOracleMode {
        match self {
            Self::Observe => crucible_session::FormalOracleMode::Observe,
            Self::Break => crucible_session::FormalOracleMode::Break,
            Self::FailClosed => crucible_session::FormalOracleMode::FailClosed,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum OracleEncodingArg {
    /// Stream newline-delimited JSON objects.
    #[default]
    Ndjson,
    /// Stream length-prefixed UTF-8 JSON frames.
    #[value(name = "binary-v1", alias = "binary_v1")]
    BinaryV1,
}

impl OracleEncodingArg {
    pub(crate) const fn oracle_encoding(self) -> crucible_engine::OracleEncoding {
        match self {
            Self::Ndjson => crucible_engine::OracleEncoding::Ndjson,
            Self::BinaryV1 => crucible_engine::OracleEncoding::BinaryV1,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum AbstractDedupArg {
    /// Penalize revisited abstract state keys without pruning concrete branches.
    #[default]
    Soft,
    /// Prune branches whose abstract state key has already been visited.
    Hard,
}

impl AbstractDedupArg {
    pub(crate) const fn abstract_dedup_mode(self) -> crucible_engine::AbstractDedupMode {
        match self {
            Self::Soft => crucible_engine::AbstractDedupMode::Soft,
            Self::Hard => crucible_engine::AbstractDedupMode::Hard,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum GuidanceOrderArg {
    /// Preserve the base search strategy order first and use guidance to rank ties.
    #[default]
    #[value(name = "strategy-primary", alias = "strategy_primary")]
    StrategyPrimary,
    /// Rank frontier candidates by descending formal-guidance score first.
    #[value(name = "best-first", alias = "best_first")]
    BestFirst,
}

impl GuidanceOrderArg {
    pub(crate) const fn is_best_first(self) -> bool {
        matches!(self, Self::BestFirst)
    }
}

#[derive(Args, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FormalOracleArgs {
    /// Built-in Lean formal model name to attach (repeatable).
    #[arg(long, value_name = "MODEL")]
    pub(crate) formal_model: Vec<String>,
    /// External workload formal oracle executable path (repeatable).
    #[arg(long, value_name = "PATH")]
    pub(crate) workload_oracle: Vec<PathBuf>,
    /// Formal trace channel profile. Default: auto.
    #[arg(
        long,
        value_enum,
        value_name = "PROFILE",
        default_value_t = TraceProfileArg::Auto
    )]
    pub(crate) trace_profile: TraceProfileArg,
    /// Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`).
    #[arg(long, value_name = "CHAN[:CAP]")]
    pub(crate) trace_enable: Vec<String>,
    /// Disable one formal trace channel (`CHAN`).
    #[arg(long, value_name = "CHAN")]
    pub(crate) trace_disable: Vec<String>,
    /// Reaction mode when a formal oracle reports a violation. Default: observe.
    #[arg(
        long,
        value_enum,
        value_name = "observe|break|fail-closed",
        default_value_t = OracleModeArg::Observe
    )]
    pub(crate) oracle_mode: OracleModeArg,
    /// Wire encoding negotiated with formal oracle processes. Default: ndjson.
    #[arg(
        long,
        value_enum,
        value_name = "ndjson|binary-v1",
        default_value_t = OracleEncodingArg::Ndjson
    )]
    pub(crate) oracle_encoding: OracleEncodingArg,
    /// Semantic abstract-state deduplication mode for guided exploration. Default: soft.
    #[arg(
        long,
        value_enum,
        value_name = "soft|hard",
        default_value_t = AbstractDedupArg::Soft
    )]
    pub(crate) abstract_dedup: AbstractDedupArg,
    /// Frontier ordering for formal-guided graph search. Default: strategy-primary.
    #[arg(
        long,
        value_enum,
        value_name = "strategy-primary|best-first",
        default_value_t = GuidanceOrderArg::StrategyPrimary
    )]
    pub(crate) guidance_order: GuidanceOrderArg,
    /// Formal validation resolution level. Default: event.
    #[arg(
        long,
        value_enum,
        value_name = "event|fault-boundary|instruction",
        default_value_t = FormalResolution::Event
    )]
    pub(crate) formal_resolution: FormalResolution,
}

impl FormalOracleArgs {
    /// Parses one `--trace-enable CHAN[:CAP]` argument fail-closed.
    pub(crate) fn parse_trace_enable_spec(
        spec: &str,
    ) -> Result<(crucible_engine::TraceChannel, Option<u32>), String> {
        let (channel_raw, cap) = match spec.split_once(':') {
            Some((chan, cap_raw)) => {
                if cap_raw.is_empty() {
                    return Err(format!(
                        "--trace-enable `{spec}` has an empty payload cap after `:`"
                    ));
                }
                let parsed_cap = cap_raw.parse::<u32>().map_err(|error| {
                    format!("--trace-enable `{spec}` has invalid payload cap `{cap_raw}`: {error}")
                })?;
                (chan, Some(parsed_cap))
            }
            None => (spec, None),
        };

        let channel = crucible_engine::TraceChannel::parse_name(channel_raw).ok_or_else(|| {
            format!("--trace-enable unknown formal trace channel `{channel_raw}`")
        })?;

        if let Some(bytes) = cap
            && bytes > 0
            && !channel.is_payload_bearing()
        {
            return Err(format!(
                "--trace-enable `{spec}` requested a {bytes}-byte payload cap on non-payload channel `{channel}`"
            ));
        }

        Ok((channel, cap))
    }

    /// Parses one `--trace-disable CHAN` argument fail-closed.
    pub(crate) fn parse_trace_disable_spec(
        spec: &str,
    ) -> Result<crucible_engine::TraceChannel, String> {
        crucible_engine::TraceChannel::parse_name(spec)
            .ok_or_else(|| format!("--trace-disable unknown formal trace channel `{spec}`"))
    }

    /// Validates static CLI flag syntax and constructs the baseline trace config
    /// before launching any backend or oracle.
    pub(crate) fn validate_static(&self) -> Result<(), CliError> {
        let _models = self.effective_formal_models()?;
        let _trace_config = self.resolve_trace_config(&[])?;
        let _mode = self.oracle_mode.oracle_mode();
        let _encoding = self.oracle_encoding.oracle_encoding();
        let _dedup = self.abstract_dedup.abstract_dedup_mode();
        Ok(())
    }

    /// Resolves the ordered list of built-in `crucible-model` sidecars to spawn
    /// for the configured `--formal-resolution` and `--formal-model` arguments.
    ///
    /// - [`FormalResolution::Event`] returns only explicitly configured
    ///   `--formal-model` entries.
    /// - [`FormalResolution::FaultBoundary`] appends the four sub-quantum
    ///   fault-boundary models (`fault-engine`, `rr-clock`, `cpu-fault-slices`,
    ///   `accelerator`) without duplicating user-supplied entries while
    ///   preserving user order.
    /// - [`FormalResolution::Instruction`] fails closed because instruction-level
    ///   execution is reserved for future ISA-execution layers (Layers 4-5).
    pub(crate) fn effective_formal_models(&self) -> Result<Vec<String>, CliError> {
        match self.formal_resolution {
            FormalResolution::Event => Ok(self.formal_model.clone()),
            FormalResolution::FaultBoundary => {
                let mut models = Vec::with_capacity(
                    self.formal_model.len() + FAULT_BOUNDARY_FORMAL_MODELS.len(),
                );
                for model in &self.formal_model {
                    if !models.iter().any(|existing| existing == model) {
                        models.push(model.clone());
                    }
                }
                for model in FAULT_BOUNDARY_FORMAL_MODELS {
                    if !models.iter().any(|existing| existing == model) {
                        models.push(model.to_owned());
                    }
                }
                Ok(models)
            }
            FormalResolution::Instruction => Err(usage_error(
                "--formal-resolution instruction is not yet supported: instruction-level \
                 execution is reserved for future ISA-execution layers (Layers 4-5); \
                 use `--formal-resolution event` or `--formal-resolution fault-boundary`",
            )),
        }
    }

    fn validate_flag_syntax(&self) -> Result<(), CliError> {
        if self.formal_resolution == FormalResolution::Instruction {
            let _ = self.effective_formal_models()?;
        }
        for model in &self.formal_model {
            if model.trim().is_empty() {
                return Err(usage_error("--formal-model must not be empty"));
            }
        }
        for path in &self.workload_oracle {
            if path.as_os_str().is_empty() {
                return Err(usage_error("--workload-oracle path must not be empty"));
            }
        }
        for spec in &self.trace_enable {
            Self::parse_trace_enable_spec(spec).map_err(usage_error)?;
        }
        for spec in &self.trace_disable {
            Self::parse_trace_disable_spec(spec).map_err(usage_error)?;
        }
        Ok(())
    }

    /// Returns `true` when at least one `--formal-model`, `--workload-oracle`,
    /// or non-default `--formal-resolution` sidecar set was requested.
    #[must_use]
    pub(crate) fn has_attached_oracles(&self) -> bool {
        !self.formal_model.is_empty()
            || !self.workload_oracle.is_empty()
            || self.formal_resolution != FormalResolution::Event
    }

    /// Returns `true` when any explicit trace profile or channel override flag
    /// was supplied beyond the default `--trace-profile auto`.
    #[must_use]
    pub(crate) fn has_explicit_trace_config(&self) -> bool {
        self.trace_profile != TraceProfileArg::Auto
            || !self.trace_enable.is_empty()
            || !self.trace_disable.is_empty()
    }

    /// Returns `true` when formal oracle attachment, non-default formal
    /// resolution, or explicit trace routing must be wired into the session or
    /// lifecycle.
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        self.has_attached_oracles() || self.has_explicit_trace_config()
    }

    /// Fails closed when local sidecar flags (`--formal-model`,
    /// `--workload-oracle`, or non-default `--formal-resolution`) are combined
    /// with a remote `--daemon` target.
    pub(crate) fn reject_for_remote_daemon(&self, subcommand: &str) -> Result<(), CliError> {
        if self.has_attached_oracles() {
            return Err(usage_error(format!(
                "--formal-model, --workload-oracle, and --formal-resolution spawn local formal oracle sidecars and cannot be used with remote --daemon in `{subcommand}`"
            )));
        }
        Ok(())
    }

    /// Spawns every requested `--formal-model` and `--workload-oracle` sidecar,
    /// completes each `crucible.formal-oracle.v1` `hello` handshake, and
    /// validates the resolved [`crucible_engine::TraceConfig`] fail-closed
    /// before any VM or session launches.
    pub(crate) fn spawn_and_resolve(&self) -> Result<ResolvedFormalOracles, CliError> {
        let model_program = std::env::var_os(CRUCIBLE_MODEL_ENV)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| OsString::from("crucible-model"));
        self.spawn_and_resolve_with_model_program(&model_program)
    }

    pub(crate) fn spawn_and_resolve_with_model_program(
        &self,
        model_program: &std::ffi::OsStr,
    ) -> Result<ResolvedFormalOracles, CliError> {
        self.validate_flag_syntax()?;
        let effective_models = self.effective_formal_models()?;

        let mode = self.oracle_mode.oracle_mode();
        let encoding = self.oracle_encoding.oracle_encoding();
        let dedup_mode = self.abstract_dedup.abstract_dedup_mode();

        let mut spawned = Vec::with_capacity(effective_models.len() + self.workload_oracle.len());
        for model in &effective_models {
            let client = crucible_session::FormalOracleClient::spawn_command(
                model_program,
                ["serve", model.as_str()],
                mode,
                encoding,
            )
            .map_err(|error| {
                backend_error(format!(
                    "failed to spawn formal model oracle `{model}` via `{}`: {error}",
                    Path::new(model_program).display()
                ))
            })?;
            spawned.push(client);
        }

        for path in &self.workload_oracle {
            let client = crucible_session::FormalOracleClient::spawn_command(
                path,
                ["serve"],
                mode,
                encoding,
            )
            .map_err(|error| {
                backend_error(format!(
                    "failed to spawn workload oracle `{}`: {error}",
                    path.display()
                ))
            })?;
            spawned.push(client);
        }

        let capabilities: Vec<crucible_engine::OracleHelloCapabilities> = spawned
            .iter()
            .map(|client| client.capabilities().clone())
            .collect();
        let trace_config = self.resolve_trace_config(&capabilities)?;
        for client in &spawned {
            client
                .validate_trace_config(&trace_config)
                .map_err(|error| usage_error(error.to_string()))?;
        }

        let clients = spawned
            .into_iter()
            .map(|client| Arc::new(Mutex::new(client)))
            .collect();

        Ok(ResolvedFormalOracles {
            trace_config,
            mode,
            dedup_mode,
            guided_best_first: self.guidance_order.is_best_first(),
            clients,
            capabilities,
            trace_cache: Mutex::new(
                crucible_daemon::qemu_campaign_lifecycle::AnchorFormalTraceCache::new(),
            ),
        })
    }

    /// Resolves `--trace-profile`, `--trace-enable`, and `--trace-disable`
    /// against `attached_oracles` into a validated [`crucible_engine::TraceConfig`].
    ///
    /// Fails closed when any override is malformed or when the resolved
    /// configuration fails [`crucible_engine::TraceConfig::validate_against_oracle`]
    /// for any attached oracle.
    pub(crate) fn resolve_trace_config(
        &self,
        attached_oracles: &[crucible_engine::OracleHelloCapabilities],
    ) -> Result<crucible_engine::TraceConfig, CliError> {
        self.validate_flag_syntax()?;

        let profile = self.trace_profile.trace_profile();
        let mut config = match profile {
            crucible_engine::TraceProfile::Auto => {
                crucible_engine::TraceConfig::for_auto_oracles(attached_oracles)
            }
            other => crucible_engine::TraceConfig::from_profile(other),
        };

        for spec in &self.trace_enable {
            let (channel, cap) = Self::parse_trace_enable_spec(spec).map_err(usage_error)?;
            config.enable(channel, cap);
        }
        for spec in &self.trace_disable {
            let channel = Self::parse_trace_disable_spec(spec).map_err(usage_error)?;
            config.disable(channel);
        }

        for oracle in attached_oracles {
            config
                .validate_against_oracle(oracle)
                .map_err(|error| usage_error(error.to_string()))?;
        }

        Ok(config)
    }
}

/// Summary of evaluating drained formal trace events across attached oracles
/// after a batch campaign or replay execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FormalOracleBatchEvaluation {
    pub(crate) evaluated_events: usize,
    pub(crate) violations: Vec<crucible_session::FormalOracleViolation>,
}

/// Spawned and capability-validated formal oracle sidecar set ready to attach
/// to a session [`crucible_session::Engine`] or evaluate a batch trace sink.
pub(crate) struct ResolvedFormalOracles {
    trace_config: crucible_engine::TraceConfig,
    mode: crucible_session::FormalOracleMode,
    dedup_mode: crucible_engine::AbstractDedupMode,
    guided_best_first: bool,
    clients: Vec<Arc<Mutex<crucible_session::FormalOracleClient>>>,
    capabilities: Vec<crucible_engine::OracleHelloCapabilities>,
    trace_cache: Mutex<crucible_daemon::qemu_campaign_lifecycle::AnchorFormalTraceCache>,
}

impl ResolvedFormalOracles {
    /// Returns the validated [`crucible_engine::TraceConfig`] covering all
    /// spawned oracles and CLI overrides.
    #[must_use]
    pub(crate) const fn trace_config(&self) -> crucible_engine::TraceConfig {
        self.trace_config
    }

    /// Returns the configured enforcement mode (`Observe`, `Break`, or `FailClosed`).
    #[must_use]
    pub(crate) const fn mode(&self) -> crucible_session::FormalOracleMode {
        self.mode
    }

    /// Returns the configured semantic deduplication mode (`Soft` or `Hard`).
    #[must_use]
    pub(crate) const fn dedup_mode(&self) -> crucible_engine::AbstractDedupMode {
        self.dedup_mode
    }

    /// Reports whether guidance-primary `"best-first"` ordering was requested.
    #[must_use]
    pub(crate) const fn guided_best_first(&self) -> bool {
        self.guided_best_first
    }

    /// Returns the negotiated `hello` capability advertisements for all spawned oracles.
    #[must_use]
    pub(crate) fn capabilities(&self) -> &[crucible_engine::OracleHelloCapabilities] {
        &self.capabilities
    }

    /// Creates a shared [`crucible_session::SessionFormalTraceSink`] initialized
    /// to this resolved trace mask.
    #[must_use]
    pub(crate) fn new_shared_sink(&self) -> Arc<crucible_session::SessionFormalTraceSink> {
        Arc::new(crucible_session::SessionFormalTraceSink::new(
            self.trace_config.mask,
        ))
    }

    /// Configures `engine`'s formal trace config/sink and attaches every spawned
    /// oracle client as a [`crucible_session::FormalOracleHook`].
    ///
    /// # Errors
    ///
    /// Returns [`crucible_session::FormalOracleError::CapabilityMismatch`] if
    /// any oracle fails capability validation against `self.trace_config`.
    pub(crate) fn attach_to_engine<L>(
        &self,
        engine: &mut crucible_session::Engine<L>,
        shared_sink: Option<Arc<crucible_session::SessionFormalTraceSink>>,
    ) -> Result<(), crucible_session::FormalOracleError> {
        if let Some(sink) = shared_sink {
            engine.set_formal_trace_sink(sink);
        }
        engine.set_formal_trace_config(self.trace_config);

        for (client, caps) in self.clients.iter().zip(&self.capabilities) {
            let hook = SharedFormalOracleHook {
                client: Arc::clone(client),
                mode: self.mode,
                capabilities: caps.clone(),
            };
            engine.attach_formal_oracle(Box::new(hook))?;
        }
        Ok(())
    }

    /// Drains buffered formal trace events from `sink` and evaluates them
    /// across all spawned oracle clients, enforcing `Observe`, `Break`, and
    /// `FailClosed` semantics.
    pub(crate) fn drain_and_evaluate(
        &self,
        sink: &crucible_session::SessionFormalTraceSink,
        quantum_index: u64,
    ) -> Result<FormalOracleBatchEvaluation, CliError> {
        let drained = sink.drain();
        let evaluated_events = drained.len();
        if self.clients.is_empty() {
            return Ok(FormalOracleBatchEvaluation {
                evaluated_events,
                violations: Vec::new(),
            });
        }

        let mut violations = Vec::new();
        for (client, caps) in self.clients.iter().zip(&self.capabilities) {
            let subscribed = crucible_session::oracle_subscribed_mask(caps);
            let verdict = {
                let mut guard = client.lock().unwrap_or_else(PoisonError::into_inner);
                if subscribed.is_empty() {
                    guard.step_batch(quantum_index, &drained)
                } else {
                    let filtered: Vec<crucible_engine::FormalTraceEvent> = drained
                        .iter()
                        .filter(|event| subscribed.contains(event.channel()))
                        .cloned()
                        .collect();
                    guard.step_batch(quantum_index, &filtered)
                }
            }
            .map_err(|error| {
                backend_error(format!(
                    "formal oracle `{}` evaluation failed: {error}",
                    caps.oracle_id
                ))
            })?;

            if let crucible_session::OracleStepVerdict::Violation(violation) = verdict {
                match self.mode {
                    crucible_session::FormalOracleMode::Observe => {
                        violations.push(violation);
                    }
                    crucible_session::FormalOracleMode::Break => {
                        return Err(backend_error(format!(
                            "formal oracle `{}` halted batch execution (mode=break): {} ({})",
                            violation.oracle_id,
                            violation.canonical_label(),
                            violation.reason
                        )));
                    }
                    crucible_session::FormalOracleMode::FailClosed => {
                        return Err(backend_error(format!(
                            "formal oracle `{}` failed closed: {} ({})",
                            violation.oracle_id,
                            violation.canonical_label(),
                            violation.reason
                        )));
                    }
                }
            }
        }

        Ok(FormalOracleBatchEvaluation {
            evaluated_events,
            violations,
        })
    }

    /// Builds the canonical [`crucible_campaign::FormalOracleLineagePin`]
    /// committing to the attached oracle digests, union of required trace
    /// channels, and active semantic deduplication mode.
    ///
    /// Returns `Ok(None)` when no oracle sidecars were spawned.
    pub(crate) fn lineage_pin(
        &self,
    ) -> Result<Option<crucible_campaign::FormalOracleLineagePin>, CliError> {
        if self.capabilities.is_empty() {
            return Ok(None);
        }

        let oracle_digest = if self.capabilities.len() == 1 {
            self.capabilities[0].oracle_digest.clone()
        } else {
            let mut pairs: Vec<(&str, &str)> = self
                .capabilities
                .iter()
                .map(|caps| (caps.oracle_id.as_str(), caps.oracle_digest.as_str()))
                .collect();
            pairs.sort_unstable();
            let mut material = String::new();
            for (id, digest) in pairs {
                material.push_str(id);
                material.push('=');
                material.push_str(digest);
                material.push('\n');
            }
            content_address_bytes(material.as_bytes())
        };

        let required_channels: Vec<crucible_campaign::ChannelRequirement> = self
            .capabilities
            .iter()
            .flat_map(|caps| caps.required_channels.iter().copied())
            .collect();

        let pin = crucible_campaign::FormalOracleLineagePin::new(
            oracle_digest,
            required_channels,
            self.dedup_mode,
        )
        .map_err(|error| backend_error(format!("construct formal oracle lineage pin: {error}")))?;
        Ok(Some(pin))
    }

    /// Queries all guidance-capable attached oracles for deterministic
    /// [`crucible_campaign::AdversarialSeed`] prefixes.
    ///
    /// Fails closed on infrastructure, transport, crash, or timeout errors;
    /// ignores an oracle reporting only an unsupported `adversarial_seeds`
    /// query field.
    pub(crate) fn query_adversarial_seeds(
        &self,
    ) -> Result<Vec<crucible_campaign::AdversarialSeed>, CliError> {
        let mut seeds = Vec::new();
        for (client, caps) in self.clients.iter().zip(&self.capabilities) {
            if !caps.supports_guidance {
                continue;
            }
            let result = {
                let mut guard = client.lock().unwrap_or_else(PoisonError::into_inner);
                guard.query_adversarial_seeds()
            };
            match result {
                Ok(oracle_seeds) => seeds.extend(oracle_seeds),
                Err(crucible_session::FormalOracleError::ProtocolMismatch { .. }) => {}
                Err(error) => {
                    return Err(backend_error(format!(
                        "formal oracle `{}` adversarial seed query failed: {error}",
                        caps.oracle_id
                    )));
                }
            }
        }
        Ok(seeds)
    }

    /// Resets every spawned oracle cleanly, drains buffered trace events for
    /// one completed search attempt, and evaluates them at `quantum_index`.
    ///
    /// Returns `(evaluated_events, latest_guidance, violations)` while failing
    /// closed on any oracle reset, transport, crash, timeout, or protocol error.
    pub(crate) fn reset_and_evaluate_attempt(
        &self,
        sink: &crucible_session::SessionFormalTraceSink,
        quantum_index: u64,
    ) -> Result<
        (
            usize,
            Option<crucible_campaign::OracleGuidance>,
            Vec<crucible_session::FormalOracleViolation>,
        ),
        CliError,
    > {
        self.evaluate_attempt_with_anchor(sink, quantum_index, None, None)
    }

    /// Evaluates one completed attempt's drained delta trace events through
    /// [`crucible_daemon::qemu_campaign_lifecycle::AnchorFormalTraceCache`],
    /// preserving full hot-fork ancestor prefixes across both `v2` checkpointed
    /// oracles and `v1` ancestor-rope fallback oracles.
    pub(crate) fn evaluate_attempt_with_anchor(
        &self,
        sink: &crucible_session::SessionFormalTraceSink,
        quantum_index: u64,
        parent_anchor_id: Option<&str>,
        child_anchor_id: Option<&str>,
    ) -> Result<
        (
            usize,
            Option<crucible_campaign::OracleGuidance>,
            Vec<crucible_session::FormalOracleViolation>,
        ),
        CliError,
    > {
        let drained = sink.drain();
        if self.clients.is_empty() {
            return Ok((drained.len(), None, Vec::new()));
        }

        let mut guards: Vec<std::sync::MutexGuard<'_, crucible_session::FormalOracleClient>> =
            Vec::with_capacity(self.clients.len());
        for client in &self.clients {
            guards.push(client.lock().unwrap_or_else(PoisonError::into_inner));
        }
        let mut backends: Vec<&mut crucible_session::FormalOracleClient> =
            guards.iter_mut().map(|guard| &mut **guard).collect();

        let mut cache = self
            .trace_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let outcome = cache
            .evaluate_attempt(
                &mut backends,
                parent_anchor_id,
                child_anchor_id,
                &drained,
                quantum_index,
            )
            .map_err(|error| {
                backend_error(format!("formal oracle cached evaluation failed: {error}"))
            })?;

        Ok((
            outcome.evaluated_events,
            outcome.guidance,
            outcome.violations,
        ))
    }

    /// Releases an evicted hot-fork anchor from
    /// [`crucible_daemon::qemu_campaign_lifecycle::AnchorFormalTraceCache`] and
    /// issues `drop_checkpoint` on every `v2` oracle holding that snapshot.
    pub(crate) fn drop_anchor_checkpoint(&self, anchor_id: &str) {
        if self.clients.is_empty() {
            return;
        }
        let mut guards: Vec<std::sync::MutexGuard<'_, crucible_session::FormalOracleClient>> =
            Vec::with_capacity(self.clients.len());
        for client in &self.clients {
            guards.push(client.lock().unwrap_or_else(PoisonError::into_inner));
        }
        let mut backends: Vec<&mut crucible_session::FormalOracleClient> =
            guards.iter_mut().map(|guard| &mut **guard).collect();
        let mut cache = self
            .trace_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.drop_anchor(anchor_id, &mut backends);
    }

    /// Queries every `v2` choice-scoring oracle (`supports_score_choices()`)
    /// for deterministic action-conditioned priors over `choices`.
    pub(crate) fn score_choices(
        &self,
        choices: &[crucible_campaign::ChoiceCandidate],
    ) -> Result<Vec<crucible_campaign::SuggestedChoice>, CliError> {
        if choices.is_empty() || self.clients.is_empty() {
            return Ok(Vec::new());
        }
        let mut all_scores = Vec::new();
        for (client, caps) in self.clients.iter().zip(&self.capabilities) {
            let mut guard = client.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.supports_score_choices() {
                continue;
            }
            let scored = guard.score_choices(choices).map_err(|error| {
                backend_error(format!(
                    "formal oracle `{}` score_choices failed: {error}",
                    caps.oracle_id
                ))
            })?;
            all_scores.extend(scored);
        }
        Ok(all_scores)
    }
}

struct SharedFormalOracleHook {
    client: Arc<Mutex<crucible_session::FormalOracleClient>>,
    mode: crucible_session::FormalOracleMode,
    capabilities: crucible_engine::OracleHelloCapabilities,
}

impl crucible_session::FormalOracleHook for SharedFormalOracleHook {
    fn mode(&self) -> crucible_session::FormalOracleMode {
        self.mode
    }

    fn capabilities(&self) -> &crucible_engine::OracleHelloCapabilities {
        &self.capabilities
    }

    fn on_quantum_boundary(
        &mut self,
        quantum_index: u64,
        events: &[crucible_engine::FormalTraceEvent],
    ) -> Result<crucible_session::OracleStepVerdict, crucible_session::FormalOracleError> {
        let mut guard = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        guard.step_batch(quantum_index, events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_oracle_flags_parse_across_run_debug_and_replay() -> Result<(), Box<dyn Error>> {
        let run_cli = Cli::parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-model",
            "scheduler",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
            "--trace-profile",
            "workload-net",
            "--trace-enable",
            "net_frames:512",
            "--trace-enable",
            "scheduler",
            "--trace-disable",
            "guest-markers",
            "--oracle-mode",
            "break",
            "--oracle-encoding",
            "binary-v1",
            "--abstract-dedup",
            "hard",
        ]);
        let Commands::Run(run_args) = run_cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(run_args.formal_oracle.formal_model, vec!["scheduler"]);
        assert_eq!(
            run_args.formal_oracle.workload_oracle,
            vec![PathBuf::from("/opt/oracles/spatial-pacing-oracle")]
        );
        assert_eq!(
            run_args.formal_oracle.trace_profile,
            TraceProfileArg::WorkloadNet
        );
        assert_eq!(
            run_args.formal_oracle.trace_enable,
            vec!["net_frames:512", "scheduler"]
        );
        assert_eq!(run_args.formal_oracle.trace_disable, vec!["guest-markers"]);
        assert_eq!(
            run_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::Break
        );
        assert_eq!(
            run_args.formal_oracle.oracle_encoding.oracle_encoding(),
            crucible_engine::OracleEncoding::BinaryV1
        );
        assert_eq!(
            run_args.formal_oracle.abstract_dedup.abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Hard
        );

        let debug_cli = Cli::parse_from([
            "crucible",
            "debug",
            "artifact.crucible",
            "--formal-model",
            "node-contract",
            "--oracle-mode",
            "fail-closed",
        ]);
        let Commands::Debug(debug_args) = debug_cli.command else {
            panic!("expected debug subcommand");
        };
        assert_eq!(debug_args.formal_oracle.formal_model, vec!["node-contract"]);
        assert_eq!(
            debug_args.formal_oracle.trace_profile,
            TraceProfileArg::Auto
        );
        assert_eq!(
            debug_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::FailClosed
        );
        assert_eq!(
            debug_args.formal_oracle.oracle_encoding.oracle_encoding(),
            crucible_engine::OracleEncoding::Ndjson
        );
        assert_eq!(
            debug_args
                .formal_oracle
                .abstract_dedup
                .abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Soft
        );

        let replay_cli = Cli::parse_from([
            "crucible",
            "replay",
            "artifact.crucible",
            "--workload-oracle",
            "/bin/spatial-pacing-oracle",
            "--trace-profile",
            "full-debug",
            "--abstract-dedup",
            "soft",
        ]);
        let Commands::Replay(replay_args) = replay_cli.command else {
            panic!("expected replay subcommand");
        };
        assert_eq!(
            replay_args.formal_oracle.trace_profile.trace_profile(),
            crucible_engine::TraceProfile::FullDebug
        );
        assert_eq!(
            replay_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::Observe
        );
        assert_eq!(
            replay_args
                .formal_oracle
                .abstract_dedup
                .abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Soft
        );

        assert!(
            Cli::try_parse_from([
                "crucible",
                "run",
                "builtin:happy-path.scn",
                "--abstract-dedup",
                "invalid",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn formal_oracle_trace_config_resolution_fails_closed() -> Result<(), Box<dyn Error>> {
        let oracle = crucible_engine::OracleHelloCapabilities {
            oracle_id: String::from("crucible-workload/spatial-pacing"),
            oracle_digest: String::from("blake3:1111"),
            encoding: crucible_engine::OracleEncoding::Ndjson,
            required_channels: vec![
                crucible_engine::ChannelRequirement::with_min_payload_bytes(
                    crucible_engine::TraceChannel::NET_FRAMES,
                    128,
                ),
                crucible_engine::ChannelRequirement::channel_only(
                    crucible_engine::TraceChannel::FAULT_SIGNAL,
                ),
            ],
            optional_channels: vec![crucible_engine::ChannelRequirement::channel_only(
                crucible_engine::TraceChannel::GUEST_MARKERS,
            )],
            supports_guidance: false,
        };

        // Auto profile computes the exact minimal mask and satisfies validation.
        let auto_args = FormalOracleArgs::default();
        let resolved = auto_args.resolve_trace_config(&[oracle.clone()])?;
        assert!(resolved.is_enabled(crucible_engine::TraceChannel::NET_FRAMES));
        assert!(resolved.is_enabled(crucible_engine::TraceChannel::FAULT_SIGNAL));
        assert!(!resolved.is_enabled(crucible_engine::TraceChannel::GUEST_MARKERS));
        assert_eq!(resolved.net_payload_prefix_bytes, 128);

        // Disabling a required channel fails closed.
        let disabled_args = FormalOracleArgs {
            trace_disable: vec![String::from("fault-signal")],
            ..FormalOracleArgs::default()
        };
        assert!(
            disabled_args
                .resolve_trace_config(&[oracle.clone()])
                .is_err()
        );

        // Lowering payload cap below the oracle minimum fails closed.
        let small_cap_args = FormalOracleArgs {
            trace_enable: vec![String::from("net_frames:64")],
            ..FormalOracleArgs::default()
        };
        assert!(
            small_cap_args
                .resolve_trace_config(&[oracle.clone()])
                .is_err()
        );

        // Specifying a non-zero cap on a non-payload channel fails closed.
        let bad_cap_args = FormalOracleArgs {
            trace_enable: vec![String::from("barrier:32")],
            ..FormalOracleArgs::default()
        };
        assert!(bad_cap_args.validate_static().is_err());

        // Unknown channel name fails closed.
        let unknown_chan = FormalOracleArgs {
            trace_enable: vec![String::from("nonexistent")],
            ..FormalOracleArgs::default()
        };
        assert!(unknown_chan.validate_static().is_err());
        Ok(())
    }

    #[test]
    fn campaign_replay_and_debug_help_expose_all_formal_oracle_flags() {
        let mut root = Cli::command();
        root.build();
        let campaign = root
            .find_subcommand_mut("campaign")
            .unwrap_or_else(|| panic!("campaign subcommand must exist"));

        let expected_flags = [
            "--formal-model",
            "--workload-oracle",
            "--trace-profile",
            "--trace-enable",
            "--trace-disable",
            "--oracle-mode",
            "--oracle-encoding",
            "--abstract-dedup",
            "--formal-resolution",
        ];

        for sub in ["replay", "debug"] {
            let help = campaign
                .find_subcommand_mut(sub)
                .unwrap_or_else(|| panic!("campaign {sub} subcommand must exist"))
                .render_long_help()
                .to_string();
            for flag in expected_flags {
                assert!(
                    help.contains(flag),
                    "`crucible campaign {sub} --help` is missing `{flag}`:\n{help}"
                );
            }
        }
    }

    #[test]
    fn formal_oracle_plans_and_remote_daemon_fail_closed() -> Result<(), Box<dyn Error>> {
        // Default args are inactive.
        let default_args = FormalOracleArgs::default();
        assert!(!default_args.has_attached_oracles());
        assert!(!default_args.has_explicit_trace_config());
        assert!(!default_args.is_active());

        // `plan_run_invocation` retains formal_oracle on RunInvocationPlan.
        let run_cli = Cli::try_parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-model",
            "scheduler",
            "--oracle-mode",
            "fail-closed",
            "--abstract-dedup",
            "hard",
        ])?;
        let Commands::Run(run_args) = &run_cli.command else {
            panic!("expected run command");
        };
        let run_plan = plan_run_invocation(run_args, Path::new("."))?;
        assert!(run_plan.formal_oracle.has_attached_oracles());
        assert_eq!(run_plan.formal_oracle.formal_model, vec!["scheduler"]);
        assert_eq!(
            run_plan.formal_oracle.abstract_dedup.abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Hard
        );

        // `plan_debug_invocation` retains formal_oracle on DebugInvocationPlan.
        let debug_cli = Cli::try_parse_from([
            "crucible",
            "debug",
            "artifact.crucible",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
            "--oracle-mode",
            "break",
        ])?;
        let Commands::Debug(debug_args) = &debug_cli.command else {
            panic!("expected debug command");
        };
        let debug_plan = plan_debug_invocation(&debug_cli, debug_args)?;
        assert!(debug_plan.formal_oracle.has_attached_oracles());
        assert_eq!(
            debug_plan.formal_oracle.workload_oracle,
            vec![PathBuf::from("/opt/oracles/spatial-pacing-oracle")]
        );

        // Remote `--daemon` rejects local sidecar flags fail-closed for run and debug.
        let remote_run_cli = Cli::try_parse_from([
            "crucible",
            "--daemon",
            "http://127.0.0.1:9000",
            "--trusted-unauthenticated-daemon",
            "run",
            "builtin:happy-path.scn",
            "--formal-model",
            "scheduler",
        ])?;
        let remote_run_err = match plan_backend_selection(&remote_run_cli) {
            Ok(_) => panic!("remote run with --formal-model must fail closed"),
            Err(error) => error,
        };
        assert_eq!(remote_run_err.exit_code(), 64);
        assert!(remote_run_err.to_string().contains("--daemon"));

        let remote_debug_cli = Cli::try_parse_from([
            "crucible",
            "--daemon",
            "http://127.0.0.1:9000",
            "--trusted-unauthenticated-daemon",
            "debug",
            "--session",
            "1:1:0000000000000000000000000000000000000000000000000000000000000000",
            "--node",
            "node-a",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
        ])?;
        let remote_debug_err = match plan_backend_selection(&remote_debug_cli) {
            Ok(_) => panic!("remote debug with --workload-oracle must fail closed"),
            Err(error) => error,
        };
        assert_eq!(remote_debug_err.exit_code(), 64);
        assert!(remote_debug_err.to_string().contains("--daemon"));

        let Commands::Debug(remote_debug_args) = &remote_debug_cli.command else {
            panic!("expected debug command");
        };
        let remote_debug_plan = plan_debug_invocation(&remote_debug_cli, remote_debug_args)?;
        let relay_err = match run_remote_debug_relay(&remote_debug_cli, &remote_debug_plan) {
            Ok(()) => panic!("remote debug relay with --workload-oracle must fail closed"),
            Err(error) => error,
        };
        assert_eq!(relay_err.exit_code(), 64);

        // Missing oracle executable fails closed during spawn_and_resolve.
        let missing_oracle = FormalOracleArgs {
            workload_oracle: vec![PathBuf::from("/nonexistent/crucible-formal-oracle-binary")],
            ..FormalOracleArgs::default()
        };
        assert!(missing_oracle.spawn_and_resolve().is_err());
        Ok(())
    }

    #[test]
    fn formal_oracle_spawn_and_resolve_validates_live_binaries_when_present()
    -> Result<(), Box<dyn Error>> {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let Some(workspace_root) = manifest_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        else {
            return Ok(());
        };
        let lake_bin = workspace_root.join("formal/crucible/.lake/build/bin");
        let spatial = lake_bin.join("spatial-pacing-oracle");
        if spatial.is_file() {
            // Auto profile negotiates hello + computes required channel mask cleanly.
            let args = FormalOracleArgs {
                workload_oracle: vec![spatial.clone()],
                oracle_mode: OracleModeArg::FailClosed,
                oracle_encoding: OracleEncodingArg::BinaryV1,
                abstract_dedup: AbstractDedupArg::Soft,
                ..FormalOracleArgs::default()
            };
            let resolved = args.spawn_and_resolve()?;
            assert_eq!(resolved.capabilities().len(), 1);
            assert_eq!(
                resolved.mode(),
                crucible_session::FormalOracleMode::FailClosed
            );
            assert_eq!(
                resolved.dedup_mode(),
                crucible_engine::AbstractDedupMode::Soft
            );
            assert!(
                resolved
                    .trace_config()
                    .is_enabled(crucible_engine::TraceChannel::NET_FRAMES)
            );
            assert!(
                !resolved
                    .trace_config()
                    .is_enabled(crucible_engine::TraceChannel::FAULT_SIGNAL)
            );

            // Empty sink drain succeeds without false violations.
            let sink = resolved.new_shared_sink();
            let eval = resolved.drain_and_evaluate(&sink, 0)?;
            assert_eq!(eval.evaluated_events, 0);
            assert!(eval.violations.is_empty());

            // Disabling a required channel fails closed before any VM launches.
            let missing_channel = FormalOracleArgs {
                workload_oracle: vec![spatial],
                trace_profile: TraceProfileArg::Off,
                ..FormalOracleArgs::default()
            };
            let err = match missing_channel.spawn_and_resolve() {
                Ok(_) => panic!("trace-profile off with spatial-pacing-oracle must fail closed"),
                Err(error) => error,
            };
            assert_eq!(err.exit_code(), 64);
        }

        let crucible_model_bin = lake_bin.join("crucible-model");
        if crucible_model_bin.is_file() {
            let mut client = crucible_session::FormalOracleClient::spawn_command(
                &crucible_model_bin,
                ["serve", "node-contract"],
                crucible_session::FormalOracleMode::Observe,
                crucible_engine::OracleEncoding::Ndjson,
            )?;
            let args = FormalOracleArgs::default();
            let trace_config =
                args.resolve_trace_config(std::slice::from_ref(client.capabilities()))?;
            client.validate_trace_config(&trace_config)?;
            let _ = client.reset(None)?;
            client.shutdown()?;
        }

        Ok(())
    }

    #[test]
    fn formal_resolution_modes_attach_sub_quantum_oracles_and_fail_closed_on_instruction()
    -> Result<(), Box<dyn Error>> {
        // 1. Default `Event` resolution preserves existing behavior.
        let default_args = FormalOracleArgs::default();
        assert_eq!(default_args.formal_resolution, FormalResolution::Event);
        assert!(!default_args.is_active());
        assert!(default_args.effective_formal_models()?.is_empty());

        let event_cli = Cli::try_parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-resolution",
            "event",
            "--formal-model",
            "scheduler",
        ])?;
        let Commands::Run(event_run) = event_cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(
            event_run.formal_oracle.formal_resolution,
            FormalResolution::Event
        );
        assert!(event_run.formal_oracle.is_active());
        assert_eq!(
            event_run.formal_oracle.effective_formal_models()?,
            vec![String::from("scheduler")]
        );

        // 2. `FaultBoundary` activates without explicit `--formal-model`, appends
        //    the 4 sub-quantum models without duplicating user entries, and
        //    preserves user order.
        let fb_bare = FormalOracleArgs {
            formal_resolution: FormalResolution::FaultBoundary,
            ..FormalOracleArgs::default()
        };
        assert!(fb_bare.is_active());
        assert!(fb_bare.has_attached_oracles());
        assert_eq!(
            fb_bare.effective_formal_models()?,
            vec![
                String::from("fault-engine"),
                String::from("rr-clock"),
                String::from("cpu-fault-slices"),
                String::from("accelerator"),
            ]
        );

        let fb_cli = Cli::try_parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-resolution",
            "fault-boundary",
            "--formal-model",
            "rr-clock",
            "--formal-model",
            "scheduler",
            "--formal-model",
            "rr-clock",
        ])?;
        let Commands::Run(fb_run) = fb_cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(
            fb_run.formal_oracle.formal_resolution,
            FormalResolution::FaultBoundary
        );
        assert!(fb_run.formal_oracle.is_active());
        assert_eq!(
            fb_run.formal_oracle.effective_formal_models()?,
            vec![
                String::from("rr-clock"),
                String::from("scheduler"),
                String::from("fault-engine"),
                String::from("cpu-fault-slices"),
                String::from("accelerator"),
            ]
        );

        // `TraceProfile::Auto` across the 4 fault-boundary oracle capabilities
        // activates both `fault_signal` and `shmem_rr` without enabling unrelated channels.
        let mk_cap = |id: &str, channels: &[crucible_engine::TraceChannel]| {
            crucible_engine::OracleHelloCapabilities {
                oracle_id: id.to_owned(),
                oracle_digest: String::from("blake3:0000"),
                encoding: crucible_engine::OracleEncoding::Ndjson,
                required_channels: channels
                    .iter()
                    .copied()
                    .map(crucible_engine::ChannelRequirement::channel_only)
                    .collect(),
                optional_channels: Vec::new(),
                supports_guidance: false,
            }
        };
        let fb_caps = vec![
            mk_cap(
                "crucible-model/fault-engine",
                &[crucible_engine::TraceChannel::FAULT_SIGNAL],
            ),
            mk_cap(
                "crucible-model/rr-clock",
                &[
                    crucible_engine::TraceChannel::SHMEM_RR,
                    crucible_engine::TraceChannel::FAULT_SIGNAL,
                ],
            ),
            mk_cap(
                "crucible-model/cpu-fault-slices",
                &[
                    crucible_engine::TraceChannel::FAULT_SIGNAL,
                    crucible_engine::TraceChannel::SHMEM_RR,
                ],
            ),
            mk_cap(
                "crucible-model/accelerator",
                &[crucible_engine::TraceChannel::FAULT_SIGNAL],
            ),
        ];
        let auto_trace = fb_bare.resolve_trace_config(&fb_caps)?;
        assert!(auto_trace.is_enabled(crucible_engine::TraceChannel::FAULT_SIGNAL));
        assert!(auto_trace.is_enabled(crucible_engine::TraceChannel::SHMEM_RR));
        assert!(!auto_trace.is_enabled(crucible_engine::TraceChannel::NET_FRAMES));
        assert!(!auto_trace.is_enabled(crucible_engine::TraceChannel::DISK_IO));

        // 3. `Instruction` fails closed with an actionable Layers 4-5 error.
        let instr_cli = Cli::try_parse_from([
            "crucible",
            "run",
            "builtin:happy-path.scn",
            "--formal-resolution",
            "instruction",
        ])?;
        let Commands::Run(instr_run) = instr_cli.command else {
            panic!("expected run subcommand");
        };
        assert_eq!(
            instr_run.formal_oracle.formal_resolution,
            FormalResolution::Instruction
        );
        assert!(instr_run.formal_oracle.is_active());

        let models_err = instr_run
            .formal_oracle
            .effective_formal_models()
            .expect_err("instruction resolution must fail closed");
        assert_eq!(models_err.exit_code(), 64);
        assert!(models_err.to_string().contains("Layers 4-5"));

        let static_err = instr_run
            .formal_oracle
            .validate_static()
            .expect_err("validate_static must fail closed on instruction resolution");
        assert_eq!(static_err.exit_code(), 64);

        let spawn_err = match instr_run.formal_oracle.spawn_and_resolve() {
            Ok(_) => panic!("spawn_and_resolve must fail closed on instruction resolution"),
            Err(error) => error,
        };
        assert_eq!(spawn_err.exit_code(), 64);
        assert!(spawn_err.to_string().contains("ISA-execution"));

        // Invalid resolution value is rejected by clap.
        assert!(
            Cli::try_parse_from([
                "crucible",
                "run",
                "builtin:happy-path.scn",
                "--formal-resolution",
                "micro-op",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn formal_resolution_fault_boundary_spawns_and_evaluates_mixed_channel_events()
    -> Result<(), Box<dyn Error>> {
        use ::crucible_engine::{FormalEventSink, FormalTraceEvent, TraceChannel};

        let require_model =
            std::env::var_os("CRUCIBLE_FORMAL_REQUIRE_MODEL").is_some_and(|value| value == "1");
        let env_model = std::env::var_os(CRUCIBLE_MODEL_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .filter(|path| path.is_file());
        let lake_model = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|root| root.join("formal/crucible/.lake/build/bin/crucible-model"))
            .filter(|path| path.is_file());

        let Some(model_bin) = env_model.clone().or(lake_model) else {
            if require_model {
                return Err(
                    "CRUCIBLE_FORMAL_REQUIRE_MODEL=1 set, but compiled `crucible-model` binary was not found"
                        .into(),
                );
            }
            return Ok(());
        };

        let args = FormalOracleArgs {
            formal_resolution: FormalResolution::FaultBoundary,
            oracle_mode: OracleModeArg::FailClosed,
            ..FormalOracleArgs::default()
        };
        let resolved = if env_model.is_some() {
            args.spawn_and_resolve()?
        } else {
            args.spawn_and_resolve_with_model_program(model_bin.as_os_str())?
        };
        assert_eq!(resolved.capabilities().len(), 4);
        assert!(
            resolved
                .trace_config()
                .is_enabled(TraceChannel::FAULT_SIGNAL)
        );
        assert!(resolved.trace_config().is_enabled(TraceChannel::SHMEM_RR));

        let sink = resolved.new_shared_sink();
        let valid_batch = [
            FormalTraceEvent::AppliedFaultObserved {
                virtual_time_ticks: 5_000,
                fault_id: String::from("bind-0"),
                target: String::from("node-0"),
                kind: String::from("memory.service"),
                active: true,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("reached"),
                to_state: String::from("applying"),
                status: None,
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applying"),
                to_state: String::from("applied"),
                status: Some(String::from("applied")),
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineCommandTransition {
                node: String::from("node-0"),
                sequence: 1,
                command_kind: 20,
                phase: 1,
                prepare_only: false,
                from_state: String::from("applied"),
                to_state: String::from("acknowledged"),
                status: Some(String::from("applied")),
                target_icount: 100,
                ceiling_icount: 100,
            },
            FormalTraceEvent::FaultEngineBoundaryBatch {
                node: String::from("node-0"),
                boundary_icount: 100,
                command_count: 1,
                canonical_sequences: vec![1],
                committed: true,
            },
            FormalTraceEvent::RrMachineTransition {
                node: String::from("node-0"),
                op: String::from("retire"),
                current_vcpu: 0,
                cursor_position: 100,
                switch_quantum: 4_096,
                raw_retired: 100,
                idle_bias: 0,
                sequence: Some(1),
            },
            FormalTraceEvent::ClockModelTransition {
                node: String::from("node-0"),
                source: String::from("x86-tsc-vcpu-0"),
                op: String::from("transform"),
                base_ticks: 100,
                observed_nanos: 100,
                monotonicity: String::from("clamp_monotonic"),
                source_state: String::from("healthy"),
            },
            FormalTraceEvent::CpuFaultSliceTransition {
                node: String::from("node-0"),
                slice: String::from("memory"),
                op: String::from("configure_service"),
                vcpu: 0,
                icount: 100,
                detail: String::from(r#"{"latency_ps":250,"scope":"node"}"#),
            },
            FormalTraceEvent::AcceleratorTransition {
                node: String::from("node-0"),
                device: String::from("accelerator-0"),
                op: String::from("service"),
                sequence: 1,
                job_kind: 0,
                status: 0,
                detail: String::from(
                    r#"{"capacity_numerator":1,"capacity_denominator":1,"temperature_millikelvin":300000,"power_milliwatts":150000}"#,
                ),
            },
        ];
        for event in &valid_batch {
            sink.record(event.clone());
        }

        let eval = resolved.drain_and_evaluate(&sink, 1)?;
        assert_eq!(eval.evaluated_events, valid_batch.len());
        assert!(eval.violations.is_empty());

        // A real invalid sub-quantum event must fail closed.
        sink.record(FormalTraceEvent::FaultEngineVmStateEvent {
            node: String::from("node-0"),
            op: String::from("snapshot"),
            active_applying_count: 1,
            rule_count: 0,
        });
        let err = resolved
            .drain_and_evaluate(&sink, 2)
            .expect_err("snapshot while applying must fail closed");
        assert!(
            err.to_string().contains("failed closed"),
            "unexpected fail-closed error: {err}"
        );

        Ok(())
    }

    #[test]
    fn search_formal_oracle_flags_parse_plan_and_reject_remote_daemon() -> Result<(), Box<dyn Error>>
    {
        let search_cli = Cli::try_parse_from([
            "crucible",
            "search",
            "builtin:happy-path.scn",
            "--strategy",
            "guided",
            "--max-states",
            "12",
            "--formal-model",
            "scheduler",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
            "--trace-profile",
            "workload-net",
            "--trace-enable",
            "net_frames:512",
            "--trace-disable",
            "guest-markers",
            "--oracle-mode",
            "fail-closed",
            "--oracle-encoding",
            "binary-v1",
            "--abstract-dedup",
            "hard",
            "--formal-resolution",
            "fault-boundary",
        ])?;
        let Commands::Search(search_args) = &search_cli.command else {
            panic!("expected search subcommand");
        };
        assert_eq!(search_args.formal_oracle.formal_model, vec!["scheduler"]);
        assert_eq!(
            search_args.formal_oracle.workload_oracle,
            vec![PathBuf::from("/opt/oracles/spatial-pacing-oracle")]
        );
        assert_eq!(
            search_args.formal_oracle.trace_profile,
            TraceProfileArg::WorkloadNet
        );
        assert_eq!(
            search_args.formal_oracle.trace_enable,
            vec!["net_frames:512"]
        );
        assert_eq!(
            search_args.formal_oracle.trace_disable,
            vec!["guest-markers"]
        );
        assert_eq!(
            search_args.formal_oracle.oracle_mode.oracle_mode(),
            crucible_session::FormalOracleMode::FailClosed
        );
        assert_eq!(
            search_args.formal_oracle.oracle_encoding.oracle_encoding(),
            crucible_engine::OracleEncoding::BinaryV1
        );
        assert_eq!(
            search_args
                .formal_oracle
                .abstract_dedup
                .abstract_dedup_mode(),
            crucible_engine::AbstractDedupMode::Hard
        );
        assert_eq!(
            search_args.formal_oracle.formal_resolution,
            FormalResolution::FaultBoundary
        );

        let temp = tempfile::TempDir::new()?;
        let search_plan = plan_search_invocation(search_args, temp.path())?;
        assert_eq!(search_plan.formal_oracle, search_args.formal_oracle);

        // Combining `--daemon` with `--workload-oracle` in `crucible search` must fail closed.
        let remote_search_cli = Cli::try_parse_from([
            "crucible",
            "--daemon",
            "http://127.0.0.1:9000",
            "--trusted-unauthenticated-daemon",
            "search",
            "builtin:happy-path.scn",
            "--workload-oracle",
            "/opt/oracles/spatial-pacing-oracle",
        ])?;
        let remote_err = plan_backend_selection(&remote_search_cli)
            .expect_err("remote --daemon with --workload-oracle in search must fail closed");
        assert_eq!(remote_err.exit_code(), 64);
        assert!(
            remote_err.to_string().contains("search"),
            "remote daemon error should name `search`: {remote_err}"
        );

        // Missing `--workload-oracle` path fails closed on local double search workflow too.
        let missing_cli = Cli::try_parse_from([
            "crucible",
            "--backend",
            "double",
            "search",
            "builtin:happy-path.scn",
            "--workload-oracle",
            "/nonexistent/crucible-search-workload-oracle",
        ])?;
        let Commands::Search(missing_args) = &missing_cli.command else {
            panic!("expected search subcommand");
        };
        let missing_plan = plan_search_invocation(missing_args, temp.path())?;
        let thin_plan = plan_cli_invocation(&missing_cli);
        let backend_plan =
            plan_backend_selection(&missing_cli)?.expect("search requires backend selection");
        let spawn_err =
            run_local_double_search_workflow(&thin_plan, &backend_plan, None, &missing_plan)
                .expect_err("missing workload oracle executable must fail closed");
        assert!(
            spawn_err
                .to_string()
                .contains("failed to spawn workload oracle"),
            "unexpected error for missing workload oracle: {spawn_err}"
        );

        // Invalid channel cap fails closed statically during `plan_search_invocation`.
        let bad_cap_cli = Cli::try_parse_from([
            "crucible",
            "search",
            "builtin:happy-path.scn",
            "--trace-enable",
            "barrier:16",
        ])?;
        let Commands::Search(bad_cap_args) = &bad_cap_cli.command else {
            panic!("expected search subcommand");
        };
        let bad_cap_err = plan_search_invocation(bad_cap_args, temp.path())
            .expect_err("non-payload channel cap must fail closed");
        assert_eq!(bad_cap_err.exit_code(), 64);
        Ok(())
    }

    #[test]
    fn search_formal_oracle_resets_per_attempt_captures_guidance_and_fails_closed_on_bad_caps()
    -> Result<(), Box<dyn Error>> {
        use ::crucible_engine::FormalEventSink;
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::TempDir::new()?;
        let python = which_program("python3").or_else(|| which_program("bash"));
        let Some(python_path) = which_program("python3") else {
            let _ = python;
            return Ok(());
        };
        let script = temp.path().join("mock-guidance-oracle");
        let body = format!(
            concat!(
                "#!{}\n",
                "import json, sys\n",
                "step_count = 0\n",
                "for raw in sys.stdin:\n",
                "    raw = raw.strip()\n",
                "    if not raw:\n",
                "        continue\n",
                "    req = json.loads(raw)\n",
                "    op = req.get('op')\n",
                "    if op == 'hello':\n",
                "        print(json.dumps({{\n",
                "            'ok': True,\n",
                "            'protocol': 'crucible.formal-oracle.v1',\n",
                "            'encoding': req.get('encoding', 'ndjson'),\n",
                "            'oracle_id': 'test/mock-search-oracle',\n",
                "            'oracle_digest': 'blake3:mocksearch01',\n",
                "            'model': 'mock-search',\n",
                "            'required_channels': [{{'channel': 'net_frames', 'min_payload_bytes': 128}}],\n",
                "            'optional_channels': [],\n",
                "            'supports_guidance': True,\n",
                "        }}), flush=True)\n",
                "    elif op == 'reset':\n",
                "        step_count = 0\n",
                "        print(json.dumps({{'ok': True, 'step_count': 0, 'state': {{'steps': 0}}}}), flush=True)\n",
                "    elif op == 'query':\n",
                "        field = req.get('field')\n",
                "        if field == 'adversarial_seeds':\n",
                "            print(json.dumps({{'ok': True, 'value': []}}), flush=True)\n",
                "        elif field == 'guidance':\n",
                "            print(json.dumps({{'ok': True, 'value': {{\n",
                "                'abstract_state_key': 'state=idle',\n",
                "                'transition_kind': 'idle',\n",
                "                'margins': {{'bdp_headroom': 5000}},\n",
                "                'fork_interest': {{'priority': 10, 'tags': ['idle'], 'recommended_anchor': False}},\n",
                "                'causally_relevant_seqs': [],\n",
                "            }}}}), flush=True)\n",
                "        else:\n",
                "            print(json.dumps({{'ok': True, 'state': {{'steps': step_count}}}}), flush=True)\n",
                "    elif op == 'step_batch':\n",
                "        events = req.get('events', [])\n",
                "        step_count += len(events)\n",
                "        if any(e.get('bytes', 0) >= 9999 for e in events):\n",
                "            print(json.dumps({{\n",
                "                'ok': False,\n",
                "                'applied': 0,\n",
                "                'state': {{'steps': step_count}},\n",
                "                'results': [{{\n",
                "                    'index': 0,\n",
                "                    'ok': False,\n",
                "                    'invariant': 'bdp_limit',\n",
                "                    'failed_guard': 'frame_exceeded_bdp',\n",
                "                    'reason': 'frame bytes exceeded bdp',\n",
                "                    'causal_event_seqs': [0],\n",
                "                }}],\n",
                "            }}), flush=True)\n",
                "        else:\n",
                "            print(json.dumps({{\n",
                "                'ok': True,\n",
                "                'applied': len(events),\n",
                "                'state': {{'steps': step_count}},\n",
                "                'guidance': {{\n",
                "                    'abstract_state_key': f'steps={{step_count}}',\n",
                "                    'transition_kind': 'tx_frame',\n",
                "                    'margins': {{'bdp_headroom': 4}},\n",
                "                    'fork_interest': {{'priority': 950, 'tags': ['near_bdp_cliff'], 'recommended_anchor': True}},\n",
                "                    'causally_relevant_seqs': [0],\n",
                "                }},\n",
                "            }}), flush=True)\n",
            ),
            python_path.display()
        );
        fs::write(&script, body)?;
        let mut perms = fs::metadata(&script)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms)?;

        // Incompatible channel cap (`net_frames:64` < oracle minimum `128`) fails closed!
        let bad_cap = FormalOracleArgs {
            workload_oracle: vec![script.clone()],
            trace_enable: vec![String::from("net_frames:64")],
            oracle_encoding: OracleEncodingArg::Ndjson,
            ..FormalOracleArgs::default()
        };
        let cap_err = match bad_cap.spawn_and_resolve() {
            Ok(_) => panic!("net_frames:64 below oracle minimum 128 must fail closed"),
            Err(error) => error,
        };
        assert_eq!(cap_err.exit_code(), 64, "unexpected cap_err: {cap_err}");

        // Valid attachment negotiates auto mask, pins lineage, resets per attempt,
        // captures GuidanceSnapshot, and surfaces violations cleanly!
        let ok_args = FormalOracleArgs {
            workload_oracle: vec![script],
            oracle_mode: OracleModeArg::FailClosed,
            oracle_encoding: OracleEncodingArg::Ndjson,
            abstract_dedup: AbstractDedupArg::Hard,
            ..FormalOracleArgs::default()
        };
        let resolved = ok_args.spawn_and_resolve()?;
        let pin = resolved
            .lineage_pin()?
            .expect("attached oracle must produce lineage pin");
        assert_eq!(pin.oracle_digest, "blake3:mocksearch01");
        assert_eq!(pin.dedup_mode, crucible_campaign::AbstractDedupMode::Hard);

        let sink = resolved.new_shared_sink();
        let make_frame = |bytes: u32| crucible_engine::FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 100,
            src_node: String::from("node-a"),
            dst_node: String::from("node-b"),
            link_id: String::from("link-0"),
            priority: 0,
            seq: 1,
            bytes,
            action: String::from("tx"),
            payload_prefix_hex: String::new(),
        };

        // Attempt 1: 1 normal frame -> steps=1 and cliff guidance snapshot.
        sink.record(make_frame(256));
        let (count1, guidance1, violations1) = resolved.reset_and_evaluate_attempt(&sink, 1)?;
        assert_eq!(count1, 1);
        assert!(violations1.is_empty());
        let g1 = guidance1.expect("attempt 1 must return guidance snapshot");
        assert_eq!(g1.abstract_state_key, "steps=1");
        assert_eq!(g1.margins.get("bdp_headroom"), Some(&4));
        assert_eq!(g1.fork_interest.priority, 950);
        assert!(g1.fork_interest.recommended_anchor);

        // Attempt 2: 1 normal frame -> reset guarantees `steps=1` again (100% deterministic)!
        sink.record(make_frame(256));
        let (count2, guidance2, violations2) = resolved.reset_and_evaluate_attempt(&sink, 1)?;
        assert_eq!(count2, 1);
        assert!(violations2.is_empty());
        assert_eq!(guidance2, Some(g1));

        // Attempt 3: oversized frame triggers structured FormalOracleViolation!
        sink.record(make_frame(9999));
        let (count3, _, violations3) = resolved.reset_and_evaluate_attempt(&sink, 2)?;
        assert_eq!(count3, 1);
        assert_eq!(violations3.len(), 1);
        assert_eq!(violations3[0].invariant, "bdp_limit");
        assert_eq!(violations3[0].failed_guard, "frame_exceeded_bdp");
        Ok(())
    }

    #[test]
    fn resolved_formal_oracles_wires_anchor_trace_cache_v2_checkpoints_and_score_choices()
    -> Result<(), Box<dyn Error>> {
        use ::crucible_engine::FormalEventSink;
        use std::os::unix::fs::PermissionsExt;

        // Verify `--guidance-order best-first` CLI flag parsing.
        let cli = Cli::try_parse_from([
            "crucible",
            "search",
            "builtin:happy-path.scn",
            "--guidance-order",
            "best-first",
        ])?;
        let Commands::Search(search_args) = &cli.command else {
            panic!("expected search subcommand");
        };
        assert_eq!(
            search_args.formal_oracle.guidance_order,
            GuidanceOrderArg::BestFirst
        );

        let Some(python_path) = which_program("python3") else {
            return Ok(());
        };
        let temp = tempfile::TempDir::new()?;
        let script = temp.path().join("mock-v2-checkpoint-oracle");
        let body = format!(
            concat!(
                "#!{}\n",
                "import json, sys\n",
                "in_flight = 0\n",
                "step_count = 0\n",
                "checkpoints = {{}}\n",
                "for raw in sys.stdin:\n",
                "    raw = raw.strip()\n",
                "    if not raw:\n",
                "        continue\n",
                "    req = json.loads(raw)\n",
                "    op = req.get('op')\n",
                "    if op == 'hello':\n",
                "        print(json.dumps({{\n",
                "            'ok': True,\n",
                "            'protocol': 'crucible.formal-oracle.v2',\n",
                "            'encoding': req.get('encoding', 'ndjson'),\n",
                "            'oracle_id': 'test/mock-v2-oracle',\n",
                "            'oracle_digest': 'blake3:mockv201',\n",
                "            'model': 'mock-v2',\n",
                "            'required_channels': [{{'channel': 'net_frames', 'min_payload_bytes': 0}}],\n",
                "            'optional_channels': [],\n",
                "            'supports_guidance': True,\n",
                "            'supports_checkpoints': True,\n",
                "            'supports_score_choices': True,\n",
                "        }}), flush=True)\n",
                "    elif op == 'reset':\n",
                "        in_flight = 0\n",
                "        step_count = 0\n",
                "        print(json.dumps({{'ok': True, 'step_count': 0, 'state': {{}}}}), flush=True)\n",
                "    elif op == 'checkpoint':\n",
                "        cid = req['checkpoint_id']\n",
                "        checkpoints[cid] = (in_flight, step_count)\n",
                "        print(json.dumps({{'ok': True, 'checkpoint_id': cid, 'state_digest': f'd:{{in_flight}}', 'step_count': step_count}}), flush=True)\n",
                "    elif op == 'restore':\n",
                "        cid = req['checkpoint_id']\n",
                "        if cid not in checkpoints:\n",
                "            print(json.dumps({{'ok': False, 'error': 'unknown checkpoint'}}), flush=True)\n",
                "        else:\n",
                "            in_flight, step_count = checkpoints[cid]\n",
                "            print(json.dumps({{'ok': True, 'checkpoint_id': cid, 'step_count': step_count, 'state': {{}}}}), flush=True)\n",
                "    elif op == 'drop_checkpoint':\n",
                "        cid = req['checkpoint_id']\n",
                "        checkpoints.pop(cid, None)\n",
                "        print(json.dumps({{'ok': True}}), flush=True)\n",
                "    elif op == 'score_choices':\n",
                "        scores = []\n",
                "        for c in req.get('choices', []):\n",
                "            prior = 920000 if c.get('candidate_value') == 'true' else 80000\n",
                "            scores.append({{\n",
                "                'decision_kind': c.get('decision_kind', ''),\n",
                "                'binding_or_node': c.get('binding_or_node', ''),\n",
                "                'candidate_value': c.get('candidate_value', ''),\n",
                "                'prior_micros': prior,\n",
                "                'reason': 'mock_v2_score',\n",
                "            }})\n",
                "        print(json.dumps({{'ok': True, 'scores': scores}}), flush=True)\n",
                "    elif op == 'step_batch':\n",
                "        violated = False\n",
                "        applied = 0\n",
                "        for idx, ev in enumerate(req.get('events', [])):\n",
                "            step_count += 1\n",
                "            in_flight += int(ev.get('bytes', 0))\n",
                "            if in_flight > 500:\n",
                "                print(json.dumps({{\n",
                "                    'ok': False,\n",
                "                    'applied': applied,\n",
                "                    'state': {{'in_flight': in_flight}},\n",
                "                    'results': [{{\n",
                "                        'ok': False,\n",
                "                        'index': idx,\n",
                "                        'machine': 'mock-v2',\n",
                "                        'invariant': 'bdp_inflight_ceiling',\n",
                "                        'failed_guard': 'cumulative_bdp_exceeded',\n",
                "                        'reason': f'in_flight {{in_flight}} > 500',\n",
                "                        'causal_event_seqs': [step_count],\n",
                "                    }}],\n",
                "                }}), flush=True)\n",
                "                violated = True\n",
                "                break\n",
                "            applied += 1\n",
                "        if not violated:\n",
                "            print(json.dumps({{\n",
                "                'ok': True,\n",
                "                'applied': applied,\n",
                "                'state': {{'in_flight': in_flight}},\n",
                "                'guidance': {{\n",
                "                    'abstract_state_key': f'inflight={{in_flight}}',\n",
                "                    'transition_kind': 'emit',\n",
                "                    'margins': {{'bdp_headroom': 500 - in_flight}},\n",
                "                    'fork_interest': {{'priority': 900, 'tags': ['near_bdp_cliff'], 'recommended_anchor': True}},\n",
                "                    'causally_relevant_seqs': [step_count],\n",
                "                }},\n",
                "            }}), flush=True)\n",
            ),
            python_path.display()
        );
        std::fs::write(&script, body)?;
        let mut perms = std::fs::metadata(&script)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms)?;

        let args = FormalOracleArgs {
            workload_oracle: vec![script],
            guidance_order: GuidanceOrderArg::BestFirst,
            ..FormalOracleArgs::default()
        };
        let resolved = args.spawn_and_resolve()?;
        assert!(resolved.guided_best_first());
        let sink = resolved.new_shared_sink();

        let make_frame = |bytes: u32| crucible_engine::FormalTraceEvent::NetFrameObserved {
            virtual_time_ticks: 100,
            src_node: String::from("node-a"),
            dst_node: String::from("node-b"),
            link_id: String::from("link-0"),
            priority: 0,
            seq: 1,
            bytes,
            action: String::from("emit"),
            payload_prefix_hex: String::new(),
        };

        // 1. Root anchor emits 400 bytes -> accepted and checkpointed as `anchor-root`.
        sink.record(make_frame(400));
        let (count1, g1, v1) =
            resolved.evaluate_attempt_with_anchor(&sink, 1, None, Some("anchor-root"))?;
        assert_eq!(count1, 1);
        assert!(v1.is_empty());
        assert_eq!(
            g1.expect("root guidance").margins.get("bdp_headroom"),
            Some(&100)
        );

        // 2. Hot-forked child emits only 200 delta bytes -> restoring `anchor-root`
        // yields 400 + 200 = 600 > 500, catching the prefix-dependent violation!
        sink.record(make_frame(200));
        let (_, _, v2) =
            resolved.evaluate_attempt_with_anchor(&sink, 2, Some("anchor-root"), None)?;
        assert_eq!(v2.len(), 1);
        assert_eq!(v2[0].invariant, "bdp_inflight_ceiling");

        // 3. v2 `score_choices` RPC returns action-conditioned priors.
        let scored = resolved.score_choices(&[
            crucible_campaign::ChoiceCandidate {
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::from("link-0"),
                candidate_value: String::from("false"),
            },
            crucible_campaign::ChoiceCandidate {
                decision_kind: String::from("fault_injection"),
                binding_or_node: String::from("link-0"),
                candidate_value: String::from("true"),
            },
        ])?;
        assert_eq!(scored.len(), 2);
        assert_eq!(scored[0].prior_micros, 80_000);
        assert_eq!(scored[1].prior_micros, 920_000);

        // 4. Evicting `anchor-root` invokes `drop_checkpoint` cleanly.
        resolved.drop_anchor_checkpoint("anchor-root");
        Ok(())
    }

    fn which_program(name: &str) -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
}
