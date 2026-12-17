//! Typed invocation plan structures and TOML schema models.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeterminismErgonomicsPlan {
    pub(crate) subcommand: CliSubcommand,
    pub(crate) seed: ResolvedSeed,
    pub(crate) seed_printed_at_run_start: bool,
    pub(crate) generated_seed_drawn_before_run: bool,
    pub(crate) generated_seed_is_identity_only: bool,
    pub(crate) failure_artifact_rule: FailureArtifactRule,
    pub(crate) trace_formats: Vec<OutputFormat>,
    pub(crate) jsonl_streams_entries: bool,
    pub(crate) format_changes_only_rendering: bool,
    pub(crate) no_wall_clock_feeds_canonical_state: bool,
}

impl DeterminismErgonomicsPlan {
    #[cfg(test)]
    pub(crate) fn satisfies_determinism_ergonomics(&self) -> bool {
        self.seed_printed_at_run_start
            && self.failure_artifact_rule.self_contained_artifact
            && self.failure_artifact_rule.replay_command_copy_pasteable
            && self.trace_formats
                == vec![OutputFormat::Jsonl, OutputFormat::Json, OutputFormat::Table]
            && self.jsonl_streams_entries
            && self.format_changes_only_rendering
            && self.no_wall_clock_feeds_canonical_state
            && match self.seed.source {
                SeedSource::Flag | SeedSource::Environment => {
                    !self.generated_seed_drawn_before_run && self.seed.value_source_pinned
                }
                SeedSource::Generated => {
                    self.generated_seed_drawn_before_run
                        && self.generated_seed_is_identity_only
                        && self.seed.value_source_pinned
                }
            }
    }

    pub(crate) fn seed_announcement(&self) -> String {
        self.seed.announcement()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedSeed {
    pub(crate) value: u64,
    pub(crate) source: SeedSource,
    pub(crate) value_source_pinned: bool,
}

impl ResolvedSeed {
    pub(crate) fn announcement(&self) -> String {
        match self.source {
            SeedSource::Flag => {
                format!("crucible: seed = {} (--seed)", format_seed(self.value))
            }
            SeedSource::Environment => {
                format!(
                    "crucible: seed = {} ({CRUCIBLE_SEED_ENV})",
                    format_seed(self.value)
                )
            }
            SeedSource::Generated => {
                format!(
                    "crucible: seed not set; generated seed = {} (set {CRUCIBLE_SEED_ENV} to pin)",
                    format_seed(self.value)
                )
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum SeedSource {
    Flag,
    Environment,
    Generated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FailureArtifactRule {
    pub(crate) self_contained_artifact: bool,
    pub(crate) replay_command_copy_pasteable: bool,
}

pub(crate) const RUN_INTERACTIVE_ACK_QUANTA_BOUND: u64 =
    crucible_control_api::STREAMING_COMMAND_MAX_ACTOR_YIELDS;
pub(crate) const SERVE_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunInvocationPlan {
    pub(crate) scenario: RunScenarioRef,
    pub(crate) save_store_root: Option<PathBuf>,
    pub(crate) artifact_dir: PathBuf,
    pub(crate) campaign_deployment: Option<PathBuf>,
    pub(crate) request_seed: Option<crucible_engine::Seed>,
    pub(crate) terminal_condition: RunTerminalCondition,
    pub(crate) max_virtual_time: Option<String>,
    pub(crate) max_virtual_time_ticks: Option<u64>,
    pub(crate) max_quanta: Option<u64>,
    pub(crate) execution_mode: RunExecutionMode,
    pub(crate) save_policy: RunSavePolicy,
    pub(crate) watch_streams_live_status: bool,
    pub(crate) startup_commands: Vec<SessionCommandKind>,
    pub(crate) initial_control_commands: Vec<SessionCommandKind>,
    pub(crate) accepted_interactive_commands: Vec<SessionCommandKind>,
    pub(crate) host_profile: VerifyHostProfile,
    pub(crate) collect_execution_fingerprints: bool,
    pub(crate) bounded_ack_quanta: u64,
    pub(crate) outcome_exit_codes: Vec<(BackendCommandStatus, i32)>,
    pub(crate) invalid_scenario_exit_code: i32,
    pub(crate) formal_oracle: FormalOracleArgs,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) execution_limits: ExecutionLimitOverrides,
    pub(crate) campaign_limits: crucible_daemon::GuardedCampaignRunLimits,
    pub(crate) resource_limits: UnprivilegedResourceOverrides,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SaveInvocationPlan {
    pub(crate) at: SaveAtArg,
    pub(crate) label: String,
    pub(crate) output: SaveOutputTarget,
    pub(crate) store_root: PathBuf,
    pub(crate) checkpoint_store: Option<PathBuf>,
    pub(crate) selector: Option<SaveAtSelector>,
    pub(crate) run_plan: RunInvocationPlan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SaveAtSelector {
    PropertyViolation { assertion: String },
    Marker { name: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavepointOracleProof {
    pub(crate) configuration: crucible_engine::ContentHash,
    pub(crate) fat_checkpoint: crucible_engine::ContentHash,
    pub(crate) thin_checkpoint: crucible_engine::ContentHash,
    pub(crate) frontier: crucible_engine::VirtualTime,
    pub(crate) schedule: crucible_engine::Schedule,
    pub(crate) store_objects: usize,
}

impl SavepointOracleProof {
    pub(crate) fn status_label(&self) -> &'static str {
        "fat==thin-passed"
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SaveOutputTarget {
    Explicit(PathBuf),
    ArtifactDir(PathBuf),
}

impl SaveOutputTarget {
    pub(crate) fn resolve(&self, label: &str, handle_digest: &str) -> PathBuf {
        match self {
            Self::Explicit(path) => path.clone(),
            Self::ArtifactDir(dir) => dir.join(format!(
                "savepoint-{}-{}.crucible-savepoint",
                sanitize_slug(label),
                short_digest(handle_digest)
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResumeInvocationPlan {
    pub(crate) artifact_dir: PathBuf,
    pub(crate) campaign_deployment: Option<PathBuf>,
    pub(crate) savepoint: ResumeSavepointRef,
    pub(crate) store_root: PathBuf,
    pub(crate) checkpoint_store: Option<PathBuf>,
    pub(crate) terminal_condition: RunTerminalCondition,
    pub(crate) max_virtual_time: Option<String>,
    pub(crate) max_virtual_time_ticks: Option<u64>,
    pub(crate) max_quanta: Option<u64>,
    pub(crate) execution_mode: RunExecutionMode,
    pub(crate) watch_streams_live_status: bool,
    pub(crate) startup_commands: Vec<SessionCommandKind>,
    pub(crate) initial_control_commands: Vec<SessionCommandKind>,
    pub(crate) accepted_interactive_commands: Vec<SessionCommandKind>,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) execution_limits: ExecutionLimitOverrides,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SearchDriverPlan {
    pub(crate) campaign_deployment: Option<PathBuf>,
    pub(crate) scenario: RunScenarioRef,
    pub(crate) strategy_arg: SearchStrategyArg,
    pub(crate) engine_strategy: crucible_engine::SearchStrategy,
    pub(crate) max_depth: Option<u64>,
    pub(crate) max_states: u64,
    pub(crate) max_virtual_time: Option<String>,
    pub(crate) max_virtual_time_ticks: Option<u64>,
    pub(crate) max_quanta: Option<u64>,
    pub(crate) budget: crucible_engine::SearchBudget,
    pub(crate) on_violation: SearchOnViolationArg,
    pub(crate) explicit_on_violation: bool,
    pub(crate) store_root: PathBuf,
    pub(crate) artifact_dir: PathBuf,
    pub(crate) findings_out: Option<PathBuf>,
    pub(crate) minimize: bool,
    pub(crate) schedule_named_truths: Option<SearchScheduleNamedTruthsPlan>,
    pub(crate) retained_evidence: Option<SearchRetainedEvidencePlan>,
    pub(crate) delegates_policy_to_advanced_engine: bool,
    pub(crate) opportunistic_replay_oracle_sampling: bool,
    pub(crate) counterexamples_are_self_contained: bool,
    pub(crate) formal_oracle: FormalOracleArgs,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) execution_limits: ExecutionLimitOverrides,
    pub(crate) campaign_limits: crucible_daemon::GuardedCampaignRunLimits,
    pub(crate) resource_limits: UnprivilegedResourceOverrides,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SearchScheduleNamedTruthsPlan {
    pub(crate) path: PathBuf,
    pub(crate) digest: String,
    pub(crate) material: Vec<u8>,
    pub(crate) truths: crucible_engine::SearchScheduleNamedPredicateTruths,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SearchRetainedEvidencePlan {
    pub(crate) path: PathBuf,
    pub(crate) digest: String,
    pub(crate) material: Vec<u8>,
    pub(crate) evidence: BTreeMap<crucible_engine::ContentHash, SearchRetainedLogAssertionEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalDoubleSearchReport {
    pub(crate) root: crucible_engine::ContentHash,
    pub(crate) expansions: usize,
    pub(crate) explored: usize,
    pub(crate) failures: usize,
    pub(crate) property_findings: usize,
    pub(crate) timeout_findings: usize,
    pub(crate) crash_findings: usize,
    pub(crate) exhausted: bool,
    pub(crate) failure_oracle: String,
    pub(crate) schedule_named_truths: String,
    pub(crate) schedule_named_truths_digest: String,
    pub(crate) retained_evidence: String,
    pub(crate) retained_evidence_digest: String,
    pub(crate) counterexample: Option<LocalDoubleSearchCounterexample>,
    pub(crate) replay_oracle_sampling: String,
    pub(crate) replay_oracle_considered: usize,
    pub(crate) replay_oracle_sampled: usize,
    pub(crate) replay_oracle_skipped: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalDoubleSearchCounterexample {
    pub(crate) configuration: crucible_engine::ContentHash,
    pub(crate) fingerprint: crucible_engine::ContentHash,
    pub(crate) artifact_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FuzzDriverPlan {
    pub(crate) campaign_deployment: Option<PathBuf>,
    pub(crate) family: FuzzFamilyRef,
    pub(crate) runs: u64,
    pub(crate) max_virtual_time: Option<String>,
    pub(crate) max_virtual_time_ticks: Option<u64>,
    pub(crate) max_quanta: Option<u64>,
    pub(crate) coverage: FuzzCoverageArg,
    pub(crate) corpus: Option<PathBuf>,
    pub(crate) store_root: PathBuf,
    pub(crate) artifact_dir: PathBuf,
    pub(crate) findings_out: Option<PathBuf>,
    pub(crate) minimize: bool,
    pub(crate) on_violation: SearchOnViolationArg,
    pub(crate) config: crucible_engine::CoverageGuidedFuzzConfig,
    pub(crate) delegates_policy_to_advanced_engine: bool,
    pub(crate) pins_one_scenario_def_per_iteration: bool,
    pub(crate) counterexamples_are_self_contained: bool,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) execution_limits: ExecutionLimitOverrides,
    pub(crate) campaign_limits: crucible_daemon::GuardedCampaignRunLimits,
    pub(crate) resource_limits: UnprivilegedResourceOverrides,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FuzzDispatchRoute {
    #[cfg(any(test, feature = "test-double"))]
    LocalDouble,
    LocalPackagedBackend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FuzzExecutionReport {
    pub(crate) family: String,
    pub(crate) corpus: Option<PathBuf>,
    pub(crate) iterations: usize,
    pub(crate) coverage_biased_order: usize,
    pub(crate) new_coverage: usize,
    pub(crate) retained_entries: usize,
    pub(crate) admissions: usize,
    pub(crate) replay_oracle_validations: u64,
    pub(crate) generated_mutants: u64,
    pub(crate) store_puts: u64,
    pub(crate) property_findings: usize,
    pub(crate) timeout_findings: usize,
    pub(crate) crash_findings: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FuzzFamilyRef {
    BuiltInFaultCampaign,
    File(PathBuf),
    Stored(crucible_engine::ContentHash),
}

impl FuzzFamilyRef {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::BuiltInFaultCampaign => crucible_engine::FAULT_CAMPAIGN_FAMILY_NAME.to_owned(),
            Self::File(path) => path.display().to_string(),
            Self::Stored(reference) => format_content_hash_ref(*reference),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliScenarioFamilyToml {
    pub(crate) schema: String,
    pub(crate) seed_space: CliSeedSpaceToml,
    pub(crate) topology_size: CliTopologySizeToml,
    pub(crate) topology_shapes: Vec<String>,
    pub(crate) fault_densities: Vec<u32>,
    pub(crate) fault_plan_toml: Option<String>,
    pub(crate) node_template: CliNodeTemplateToml,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliSearchScheduleNamedTruthsToml {
    pub(crate) schema: String,
    #[serde(default)]
    pub(crate) truth: Vec<CliSearchScheduleNamedTruthToml>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliSearchScheduleNamedTruthToml {
    pub(crate) name: String,
    pub(crate) value: bool,
    #[serde(default)]
    pub(crate) nodes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliSearchRetainedEvidenceToml {
    pub(crate) schema: String,
    #[serde(default)]
    pub(crate) evidence: Vec<CliSearchRetainedEvidenceEntryToml>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliSearchRetainedEvidenceEntryToml {
    pub(crate) configuration: String,
    pub(crate) kind: String,
    #[serde(default)]
    pub(crate) node: Option<String>,
    #[serde(default)]
    pub(crate) marker: Option<String>,
    #[serde(default)]
    pub(crate) retired_icount: Option<u64>,
    #[serde(default)]
    pub(crate) quiescent: Option<bool>,
    #[serde(default)]
    pub(crate) virtual_time_ticks: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "kebab-case")]
pub(crate) enum CliSeedSpaceToml {
    Generated { meta_seed: String, count: u32 },
    Explicit { seeds: Vec<String> },
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliTopologySizeToml {
    pub(crate) min: u32,
    pub(crate) max: u32,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CliNodeTemplateToml {
    pub(crate) fixed_icount: Option<u64>,
    pub(crate) network_idle_nanos: Option<u64>,
    pub(crate) console_marker: Option<String>,
    pub(crate) agent_signal: Option<bool>,
    pub(crate) arch: Option<String>,
    pub(crate) white_box: Option<String>,
    pub(crate) memory_mib: Option<u32>,
    pub(crate) cmdline: Option<String>,
    pub(crate) smp_vcpus: Option<u16>,
    pub(crate) kernel: Option<String>,
    pub(crate) root_image: Option<String>,
    pub(crate) initrd: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResumeSavepointRef {
    CheckpointHash(crucible_engine::ContentHash),
    Handle(Box<ResolvedSavepointHandle>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedSavepointHandle {
    pub(crate) path: PathBuf,
    pub(crate) handle: SavepointHandle,
}

impl ResumeSavepointRef {
    pub(crate) fn checkpoint(&self) -> crucible_engine::ContentHash {
        match self {
            Self::CheckpointHash(checkpoint) => *checkpoint,
            Self::Handle(resolved) => resolved.handle.checkpoint,
        }
    }

    pub(crate) fn label(&self) -> String {
        match self {
            Self::CheckpointHash(checkpoint) => format_content_hash_ref(*checkpoint),
            Self::Handle(resolved) => {
                format!("{} ({})", resolved.handle.label, resolved.path.display())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavepointHandle {
    pub(crate) label: String,
    pub(crate) checkpoint: crucible_engine::ContentHash,
    pub(crate) exact_checkpoint: Option<crucible_campaign::ExactCheckpointId>,
    pub(crate) scenario_id_hex: String,
    pub(crate) scenario_label: String,
    pub(crate) scenario_payload: Vec<u8>,
    pub(crate) schedule_payload: Vec<u8>,
    pub(crate) replay_closure_payload: Option<Vec<u8>>,
    pub(crate) frontier_ticks: u64,
    pub(crate) at: SaveAtArg,
    pub(crate) selector: Option<SaveAtSelector>,
    pub(crate) boundary_proof: Option<SavepointBoundaryProof>,
    pub(crate) boundary_predicate: Option<crucible_engine::Predicate>,
    pub(crate) terminal_condition: RunTerminalCondition,
    pub(crate) materialization: String,
    pub(crate) oracle_status: String,
    pub(crate) canonical_log_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SavepointBoundaryProof {
    Coordinate {
        frontier_ticks: u64,
        quanta: u64,
    },
    Breakpoint {
        breakpoint_id: BreakpointId,
        frontier_ticks: u64,
        quanta: u64,
    },
    CampaignMarkerEvent {
        event_sequence: u64,
        event_content_hash: crucible_engine::ContentHash,
        node: crucible_engine::NodeId,
        retired_icount: u64,
        frontier_ticks: u64,
        quanta: u64,
    },
    CampaignObservation {
        proof: Box<crucible_campaign::ObservationStopProof>,
        evidence: Box<crucible_daemon::CrucibleMeasurementReplayEvidence>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RunScenarioRef {
    BuiltInExample {
        name: String,
        form: crucible_engine::ScenarioDefForm,
        scenario: crucible_engine::ScenarioDef,
    },
    File {
        path: PathBuf,
        form: crucible_engine::ScenarioDefForm,
        scenario: crucible_engine::ScenarioDef,
    },
    Stored {
        reference: crucible_engine::ContentHash,
        form: crucible_engine::ScenarioDefForm,
        scenario: crucible_engine::ScenarioDef,
    },
}

impl RunScenarioRef {
    pub(crate) fn label(&self) -> String {
        match self {
            Self::BuiltInExample { name, .. } => name.clone(),
            Self::File { path, .. } => path.display().to_string(),
            Self::Stored { reference, .. } => format_content_hash_ref(*reference),
        }
    }

    pub(crate) fn scenario_id(&self) -> crucible_engine::ContentHash {
        match self {
            Self::BuiltInExample { scenario, .. }
            | Self::File { scenario, .. }
            | Self::Stored { scenario, .. } => scenario.id(),
        }
    }

    pub(crate) fn scenario_def(&self) -> &crucible_engine::ScenarioDef {
        match self {
            Self::BuiltInExample { scenario, .. }
            | Self::File { scenario, .. }
            | Self::Stored { scenario, .. } => scenario,
        }
    }

    pub(crate) fn scenario_form(&self) -> &crucible_engine::ScenarioDefForm {
        match self {
            Self::BuiltInExample { form, .. }
            | Self::File { form, .. }
            | Self::Stored { form, .. } => form,
        }
    }

    pub(crate) fn with_form(&self, form: crucible_engine::ScenarioDefForm) -> Self {
        let scenario = form.scenario_def();
        match self {
            Self::BuiltInExample { name, .. } => Self::BuiltInExample {
                name: name.clone(),
                form,
                scenario,
            },
            Self::File { path, .. } => Self::File {
                path: path.clone(),
                form,
                scenario,
            },
            Self::Stored { reference, .. } => Self::Stored {
                reference: *reference,
                form,
                scenario,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyInvocationPlan {
    pub(crate) mode: VerifyMode,
    pub(crate) store_root: PathBuf,
    pub(crate) artifact_dir: PathBuf,
    pub(crate) campaign_deployment: Option<PathBuf>,
    pub(crate) requested_runs: usize,
    pub(crate) reductions: Vec<VerifyReductionPlan>,
    pub(crate) compare_canonical_logs: bool,
    pub(crate) compare_fingerprint_streams: bool,
    pub(crate) pairwise_byte_identity: bool,
    pub(crate) bisection_on_divergence: bool,
    pub(crate) print_bisection_state_dump: bool,
    pub(crate) writes_side_artifacts_on_divergence: bool,
    pub(crate) applies_hostile_condition_matrix: bool,
    pub(crate) outcome_exit_codes: Vec<(BackendCommandStatus, i32)>,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) max_artifact_bytes: usize,
}

impl VerifyInvocationPlan {
    pub(crate) fn scenario(&self) -> Option<&RunScenarioRef> {
        match &self.mode {
            VerifyMode::RunScenario { scenario } => Some(scenario),
            VerifyMode::CompareArtifacts { .. } => None,
        }
    }

    pub(crate) fn surface_shape_is_consistent(&self) -> bool {
        let expected_reductions = match &self.mode {
            VerifyMode::RunScenario { .. } => {
                self.requested_runs
                    .saturating_mul(if self.applies_hostile_condition_matrix {
                        VERIFY_HOSTILE_PROFILES.len()
                    } else {
                        1
                    })
            }
            VerifyMode::CompareArtifacts { .. } => 2,
        };
        self.requested_runs > 0
            && self.reductions.len() == expected_reductions
            && self.compare_canonical_logs
            && self.compare_fingerprint_streams
            && self.pairwise_byte_identity
            && self.writes_side_artifacts_on_divergence
            && (!self.applies_hostile_condition_matrix
                || self
                    .reductions
                    .iter()
                    .any(|reduction| reduction.host_profile != VERIFY_BASELINE_PROFILE))
            && self
                .outcome_exit_codes
                .contains(&(BackendCommandStatus::Passed, 0))
            && self
                .outcome_exit_codes
                .contains(&(BackendCommandStatus::Failed, 1))
            && self
                .outcome_exit_codes
                .contains(&(BackendCommandStatus::Crashed, 3))
            && self
                .outcome_exit_codes
                .contains(&(BackendCommandStatus::Timeout, 2))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::large_enum_variant)]
pub(crate) enum VerifyMode {
    RunScenario { scenario: RunScenarioRef },
    CompareArtifacts { left: PathBuf, right: PathBuf },
}

impl VerifyMode {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::RunScenario { .. } => "run-scenario",
            Self::CompareArtifacts { .. } => "compare-artifacts",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifyReductionPlan {
    pub(crate) index: usize,
    pub(crate) run_index: usize,
    pub(crate) host_profile: VerifyHostProfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifyHostProfile {
    pub(crate) label: &'static str,
    pub(crate) executor_workers: usize,
    pub(crate) logical_cores: usize,
    pub(crate) scheduling_seed: u64,
    pub(crate) priority_pressure_iterations: u64,
    pub(crate) priority_yield_every: u64,
    pub(crate) wall_clock_skew_ms: i16,
    pub(crate) wall_clock_coarsening_ms: u64,
    pub(crate) wall_clock_backstep_every: u8,
    pub(crate) host_io_stall_ms: u64,
    pub(crate) poll_order: VerifyPollOrder,
    pub(crate) event_timeout_ms: u64,
    pub(crate) state_timeout_ms: u64,
    pub(crate) pre_poll_yields: u8,
    pub(crate) post_poll_yields: u8,
}

impl VerifyHostProfile {
    pub(crate) const fn label(self) -> &'static str {
        self.label
    }

    pub(crate) const fn for_run(mut self, run_index: usize) -> Self {
        self.scheduling_seed ^= (run_index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self
    }

    pub(crate) const fn is_valid(self) -> bool {
        self.executor_workers > 0
            && self.logical_cores > 0
            && (self.priority_pressure_iterations == 0 || self.priority_yield_every > 0)
            && self.wall_clock_coarsening_ms > 0
            && self.wall_clock_backstep_every > 0
    }

    pub(crate) const fn requires_scheduler_preemption(self) -> bool {
        self.executor_workers > 1
            || self.logical_cores > 1
            || self.priority_pressure_iterations > 0
            || self.host_io_stall_ms > 0
            || self.wall_clock_skew_ms != 0
            || self.wall_clock_coarsening_ms > 1
    }

    pub(crate) const fn applies_deadline_backstep(self) -> bool {
        self.wall_clock_skew_ms != 0
    }

    pub(crate) fn jittered_timeout_ms(self, base_ms: u64, poll_round: u64) -> u64 {
        let coarsened = base_ms.saturating_add(self.wall_clock_coarsening_ms - 1)
            / self.wall_clock_coarsening_ms
            * self.wall_clock_coarsening_ms;
        let skew_magnitude = u64::from(self.wall_clock_skew_ms.unsigned_abs());
        let skewed = if self.wall_clock_skew_ms < 0 {
            coarsened.saturating_sub(skew_magnitude)
        } else {
            coarsened.saturating_add(skew_magnitude)
        };
        let backstep =
            poll_round > 0 && poll_round.is_multiple_of(u64::from(self.wall_clock_backstep_every));
        if backstep {
            skewed.saturating_sub(self.wall_clock_coarsening_ms).max(1)
        } else {
            skewed.max(1)
        }
    }

    pub(crate) fn randomized_yields(self, poll_round: u64) -> u8 {
        if self.priority_pressure_iterations == 0 {
            return 0;
        }
        let mixed = self.scheduling_seed
            ^ poll_round.wrapping_mul(0x517c_c1b7_2722_0a95)
            ^ poll_round.rotate_left(17);
        match mixed % 4 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VerifyPollOrder {
    EventThenState,
    StateThenEvent,
}

pub(crate) const VERIFY_BASELINE_PROFILE: VerifyHostProfile = VerifyHostProfile {
    label: "quiet-single-core",
    executor_workers: 1,
    logical_cores: 1,
    scheduling_seed: 0x5eed_0017_0001,
    priority_pressure_iterations: 0,
    priority_yield_every: 1,
    wall_clock_skew_ms: 0,
    wall_clock_coarsening_ms: 1,
    wall_clock_backstep_every: u8::MAX,
    host_io_stall_ms: 0,
    poll_order: VerifyPollOrder::EventThenState,
    event_timeout_ms: 1,
    state_timeout_ms: 10,
    pre_poll_yields: 0,
    post_poll_yields: 1,
};
pub(crate) const VERIFY_HOSTILE_PROFILES: &[VerifyHostProfile] = &[
    VERIFY_BASELINE_PROFILE,
    VerifyHostProfile {
        label: "loaded-single-core",
        executor_workers: 1,
        logical_cores: 1,
        scheduling_seed: 0x5eed_0017_0011,
        priority_pressure_iterations: 4_096,
        priority_yield_every: 2,
        wall_clock_skew_ms: 3,
        wall_clock_coarsening_ms: 2,
        wall_clock_backstep_every: 3,
        host_io_stall_ms: 1,
        poll_order: VerifyPollOrder::StateThenEvent,
        event_timeout_ms: 1,
        state_timeout_ms: 10,
        pre_poll_yields: 2,
        post_poll_yields: 3,
    },
    VerifyHostProfile {
        label: "reordered-two-core",
        executor_workers: 2,
        logical_cores: 2,
        scheduling_seed: 0x5eed_0017_0022,
        priority_pressure_iterations: 2_048,
        priority_yield_every: 3,
        wall_clock_skew_ms: -2,
        wall_clock_coarsening_ms: 3,
        wall_clock_backstep_every: 2,
        host_io_stall_ms: 2,
        poll_order: VerifyPollOrder::EventThenState,
        event_timeout_ms: 3,
        state_timeout_ms: 7,
        pre_poll_yields: 1,
        post_poll_yields: 2,
    },
    VerifyHostProfile {
        label: "loaded-many-core",
        executor_workers: 4,
        logical_cores: 4,
        scheduling_seed: 0x5eed_0017_0044,
        priority_pressure_iterations: 8_192,
        priority_yield_every: 1,
        wall_clock_skew_ms: 5,
        wall_clock_coarsening_ms: 4,
        wall_clock_backstep_every: 2,
        host_io_stall_ms: 3,
        poll_order: VerifyPollOrder::StateThenEvent,
        event_timeout_ms: 2,
        state_timeout_ms: 5,
        pre_poll_yields: 3,
        post_poll_yields: 1,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RunTerminalCondition {
    Quiescence,
    VirtualTime,
    Property,
    Stopped,
}

impl RunTerminalCondition {
    pub(super) fn from_arg(arg: RunUntilArg) -> Self {
        match arg {
            RunUntilArg::Quiescence => Self::Quiescence,
            RunUntilArg::VirtualTime => Self::VirtualTime,
            RunUntilArg::Property => Self::Property,
            RunUntilArg::Stopped => Self::Stopped,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Quiescence => "quiescence",
            Self::VirtualTime => "virtual-time",
            Self::Property => "property",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RunExecutionMode {
    ToCompletion,
    Interactive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RunSavePolicy {
    OnFail,
    Always,
    Never,
}

impl RunSavePolicy {
    pub(super) fn from_arg(arg: RunSaveOnArg) -> Self {
        match arg {
            RunSaveOnArg::Fail => Self::OnFail,
            RunSaveOnArg::Always => Self::Always,
            RunSaveOnArg::Never => Self::Never,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SimBackendLifecycleLoop {
    pub(crate) backend: crucible_engine::SimBackend,
    pub(crate) quanta: u64,
    pub(crate) event_log_events: u64,
}

#[cfg(test)]
impl SimBackendLifecycleLoop {
    fn diagnostic_entry(
        &self,
        frontier: crucible_engine::VirtualTime,
    ) -> crucible_engine::SchedulerEventLogEntry {
        let mut details = BTreeMap::new();
        details.insert(
            String::from("quantum"),
            crucible_engine::EventAttributeValue::U64(self.quanta),
        );
        crucible_engine::SchedulerEventLogEntry::diagnostic(
            self.event_log_events,
            frontier,
            crucible_engine::EventDiagnosticPayload::new(
                "crucible.cli.sim-backend-lifecycle",
                crucible_engine::EventLevel::Info,
                details,
            ),
        )
    }
}

#[cfg(test)]
impl EngineLoop for SimBackendLifecycleLoop {
    impl_quantum_drive_method!(drive_quantum, QReq, QOut, QErr, |loop_state, request| {
        loop_state.quanta = loop_state.quanta.saturating_add(1);
        let frontier = crucible_engine::VirtualTime {
            ticks: loop_state.quanta,
        };
        crucible_engine::SimulationBackend::step_to(&mut loop_state.backend, frontier)?;
        let event_log_entries = vec![loop_state.diagnostic_entry(frontier)];
        loop_state.event_log_events = loop_state
            .event_log_events
            .saturating_add(event_log_entries.len() as u64);
        Ok(crucible_engine::QuantumOutcome {
            configuration: request.configuration,
            frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: Vec::new(),
            discovered_choices: Vec::new(),
            event_log_entries,
            event_log_segment_bytes: Vec::new(),
            event_log_segment_text: String::new(),
            event_log_segment_hash: None,
            event_log_offset: crucible_engine::EventLogOffset::new(
                Default::default(),
                0,
                loop_state.event_log_events,
            ),
            scheduler_quiescence: Some(crucible_engine::SchedulerQuiescence::default()),
        })
    });

    fn sample_fingerprint(
        &mut self,
        node: crucible_engine::NodeId,
    ) -> Result<crucible_engine::FingerprintSample, crucible_engine::SchedulerError> {
        crucible_engine::SimulationBackend::fingerprint(&mut self.backend, node).map_err(Into::into)
    }

    fn shutdown(
        &mut self,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        crucible_engine::SimulationBackend::shutdown(&mut self.backend)
            .map(|()| Vec::new())
            .map_err(Into::into)
    }
}
