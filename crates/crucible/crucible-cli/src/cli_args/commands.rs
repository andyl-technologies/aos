//! Run, verify, save, resume, replay, search, fuzz, debug, and serve CLI argument definitions.

use super::*;

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct RunArgs {
    /// Scenario file (the canonical TOML form) or its content hash.
    #[arg(value_name = "SCENARIO", required = true)]
    pub(crate) scenario: Option<String>,
    /// Terminal condition. Default: quiescence.
    #[arg(
        long,
        value_enum,
        value_name = "quiescence|virtual-time|property|stopped",
        default_value_t = RunUntilArg::Quiescence
    )]
    pub(crate) until: RunUntilArg,
    /// Stop with Timeout past this virtual time.
    #[arg(long, value_name = "dur", required_if_eq("until", "virtual-time"))]
    pub(crate) max_virtual_time: Option<String>,
    /// Stop with Timeout at this scheduler-quantum boundary.
    #[arg(long, value_name = "n")]
    pub(crate) max_quanta: Option<u64>,
    /// Pause at genesis and drive the session interactively.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) interactive: bool,
    /// Materialize a savepoint at the outcome. Default: never.
    #[arg(
        long,
        value_enum,
        value_name = "fail|always|never",
        default_value_t = RunSaveOnArg::Never
    )]
    pub(crate) save_on: RunSaveOnArg,
    /// Stream the live status line alongside the trace.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) watch: bool,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) stage: StageArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
    #[command(flatten)]
    pub(crate) campaign_limits: GuardedCampaignLimitsArgs,
    #[command(flatten)]
    pub(crate) resource_limits: UnprivilegedResourceLimitsArgs,
    /// Emit a mock failure artifact for gate testing.
    #[cfg(any(test, feature = "test-double"))]
    #[arg(long, hide = true, action = ArgAction::SetTrue)]
    pub(crate) emit_mock_failure_artifact: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum RunUntilArg {
    /// Stop at scheduler quiescence.
    #[default]
    Quiescence,
    /// Stop at a virtual-time budget.
    VirtualTime,
    /// Stop at a property verdict.
    Property,
    /// Stop only on an explicit stopped state.
    Stopped,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum RunSaveOnArg {
    /// Save only on failure.
    Fail,
    /// Always save at outcome.
    Always,
    /// Do not save at outcome.
    #[default]
    Never,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
#[command(group(
    ArgGroup::new("verify_input")
        .args(["scenario", "compare"])
        .required(true)
        .multiple(false)
))]
pub(crate) struct VerifyArgs {
    /// Scenario file (the canonical TOML form) or its content hash.
    #[arg(value_name = "SCENARIO")]
    pub(crate) scenario: Option<String>,
    /// Number of runs to compare. Default: 2.
    #[arg(long, value_name = "n", default_value_t = 2)]
    pub(crate) runs: usize,
    /// Run the full hostile host scheduling, clock, core, and I/O matrix.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) adversarial: bool,
    /// On divergence, run divergence-bisection and print the report.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) bisect: bool,
    /// Diff two existing reproduction artifacts instead of running.
    #[arg(long, value_names = ["a", "b"], num_args = 2)]
    pub(crate) compare: Vec<PathBuf>,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) stage: StageArgs,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct SelftestArgs {
    /// Gate subset to run.
    #[arg(long, value_name = "list")]
    pub(crate) gates: Option<String>,
    /// Execute the QEMU-backed gates.
    #[cfg(any(test, feature = "test-double"))]
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) with_qemu: bool,
    /// Test-only manifest of built-in fixture names.
    #[cfg(any(test, feature = "test-double"))]
    #[arg(long, value_name = "path")]
    pub(crate) corpus: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum SaveAtArg {
    /// Stop at a virtual-time coordinate.
    VirtualTime,
    /// Stop at scheduler quiescence.
    Quiescence,
    /// Stop at a property verdict.
    Property,
    /// Stop at a named guest marker.
    Marker,
}

impl SaveAtArg {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::VirtualTime => "virtual-time",
            Self::Quiescence => "quiescence",
            Self::Property => "property",
            Self::Marker => "marker",
        }
    }
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct SaveArgs {
    /// Scenario file (the canonical TOML form) or its content hash.
    #[arg(value_name = "SCENARIO", required = true)]
    pub(crate) scenario: Option<String>,
    /// Where to stop and save. Required.
    #[arg(
        long,
        value_enum,
        value_name = "virtual-time|quiescence|property|marker",
        required = true
    )]
    pub(crate) at: Option<SaveAtArg>,
    /// Human label for the savepoint.
    #[arg(long, value_name = "name")]
    pub(crate) label: Option<String>,
    /// Coordinate for --at virtual-time.
    #[arg(long, value_name = "dur", required_if_eq("at", "virtual-time"))]
    pub(crate) max_virtual_time: Option<String>,
    /// Assertion selector for --at property.
    #[arg(long, value_name = "assertion", required_if_eq("at", "property"))]
    pub(crate) property: Option<String>,
    /// Guest marker selector for --at marker.
    #[arg(long, value_name = "name", required_if_eq("at", "marker"))]
    pub(crate) marker: Option<String>,
    /// Write the exported savepoint handle here. Default: --artifact-dir.
    #[arg(long, value_name = "path")]
    pub(crate) out: Option<PathBuf>,
    /// Durable exact checkpoint store directory.
    #[arg(long, value_name = "dir")]
    pub(crate) checkpoint_store: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResumeArgs {
    /// A current portable savepoint handle.
    #[arg(value_name = "SAVEPOINT", required = true)]
    pub(crate) savepoint: Option<String>,
    /// Terminal condition, as in `run`.
    #[arg(
        long,
        value_enum,
        value_name = "quiescence|virtual-time|property|stopped",
        default_value_t = RunUntilArg::Quiescence
    )]
    pub(crate) until: RunUntilArg,
    /// Stop with Timeout past this virtual time.
    #[arg(long, value_name = "dur", required_if_eq("until", "virtual-time"))]
    pub(crate) max_virtual_time: Option<String>,
    /// Stop with Timeout at this scheduler-quantum boundary.
    #[arg(long, value_name = "n")]
    pub(crate) max_quanta: Option<u64>,
    /// Drive the resumed session interactively (as in `run`).
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) interactive: bool,
    /// Stream the live status line.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) watch: bool,
    /// Durable exact checkpoint store directory.
    #[arg(long, value_name = "dir")]
    pub(crate) checkpoint_store: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplayArgs {
    /// A reproduction artifact or its content hash.
    #[arg(value_name = "ARTIFACT")]
    pub(crate) artifact: PathBuf,
    /// Assert the replayed canonical log is byte-identical to this one.
    #[arg(long, value_name = "original-log")]
    pub(crate) check: Option<PathBuf>,
    /// Validate a target savepoint handle.
    #[arg(long, value_name = "savepoint")]
    pub(crate) to: Option<String>,
    /// Bisect this artifact against another.
    #[arg(long, value_name = "other-artifact")]
    pub(crate) bisect: Option<PathBuf>,
    /// Inject and require authenticated bounded host scheduler preemption during live QEMU replay.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) bounded_scheduler_preemption: bool,
    /// Override the virtual-time ceiling during live replay.
    #[arg(long, value_name = "dur")]
    pub(crate) max_virtual_time: Option<String>,
    /// Override the scheduler-quantum ceiling during live replay.
    #[arg(long, value_name = "n")]
    pub(crate) max_quanta: Option<u64>,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct SearchArgs {
    /// Scenario file (the canonical TOML form) or its content hash.
    #[arg(value_name = "SCENARIO", required = true)]
    pub(crate) scenario: Option<String>,
    /// Frontier expansion strategy.
    #[arg(
        long,
        value_enum,
        value_name = "bfs|dfs|guided",
        default_value_t = SearchStrategyArg::Bfs
    )]
    pub(crate) strategy: SearchStrategyArg,
    /// Decision-depth bound.
    #[arg(long, value_name = "n")]
    pub(crate) max_depth: Option<u64>,
    /// Budget on materialized states.
    #[arg(long, value_name = "n", default_value_t = 1)]
    pub(crate) max_states: u64,
    /// Virtual-time ceiling per explored attempt.
    #[arg(long, value_name = "dur")]
    pub(crate) max_virtual_time: Option<String>,
    /// Scheduler-quantum ceiling per explored attempt.
    #[arg(long, value_name = "n")]
    pub(crate) max_quanta: Option<u64>,
    /// Stop at the first finding, or collect findings within the search bound.
    #[arg(long, value_enum, value_name = "stop|collect")]
    pub(crate) on_violation: Option<SearchOnViolationArg>,
    /// Write the signed findings ledger to this path.
    #[arg(long, value_name = "path")]
    pub(crate) findings_out: Option<PathBuf>,
    /// Run causal delta-debugging minimization on discovered findings.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) minimize: bool,
    /// Load schedule-named assertion truth data.
    #[arg(long, value_name = "path")]
    pub(crate) schedule_named_truths: Option<PathBuf>,
    /// Load backend-retained assertion evidence.
    #[arg(long, value_name = "path")]
    pub(crate) retained_evidence: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) stage: StageArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
    #[command(flatten)]
    pub(crate) campaign_limits: GuardedCampaignLimitsArgs,
    #[command(flatten)]
    pub(crate) resource_limits: UnprivilegedResourceLimitsArgs,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
#[command(group(
    ArgGroup::new("fuzz_family")
        .args(["family", "family_flag"])
        .required(true)
        .multiple(false)
))]
pub(crate) struct FuzzArgs {
    /// A ScenarioFamily to sample.
    #[arg(value_name = "FAMILY")]
    pub(crate) family: Option<String>,
    /// A ScenarioFamily to sample.
    #[arg(long = "family", value_name = "path|hash")]
    pub(crate) family_flag: Option<String>,
    /// Number of family instances to run.
    #[arg(long, value_name = "n", default_value_t = 1)]
    pub(crate) runs: u64,
    /// Virtual-time ceiling per fuzzed attempt.
    #[arg(long, value_name = "dur")]
    pub(crate) max_virtual_time: Option<String>,
    /// Scheduler-quantum ceiling per fuzzed attempt.
    #[arg(long, value_name = "n")]
    pub(crate) max_quanta: Option<u64>,
    /// Coverage signal guiding sampling.
    #[arg(
        long,
        value_enum,
        value_name = "basic-block",
        default_value_t = FuzzCoverageArg::BasicBlock
    )]
    pub(crate) coverage: FuzzCoverageArg,
    /// Seed/regression corpus directory.
    #[arg(long, value_name = "path")]
    pub(crate) corpus: Option<PathBuf>,
    /// Stop at the first finding, or collect findings within the run bound.
    #[arg(long, value_enum, value_name = "stop|collect")]
    pub(crate) on_violation: Option<SearchOnViolationArg>,
    /// Write the signed findings ledger to this path.
    #[arg(long, value_name = "path")]
    pub(crate) findings_out: Option<PathBuf>,
    /// Run causal delta-debugging minimization on discovered findings.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) minimize: bool,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
    #[command(flatten)]
    pub(crate) campaign_limits: GuardedCampaignLimitsArgs,
    #[command(flatten)]
    pub(crate) resource_limits: UnprivilegedResourceLimitsArgs,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum SearchStrategyArg {
    /// Breadth-first frontier expansion.
    #[default]
    Bfs,
    /// Depth-first frontier expansion.
    Dfs,
    /// Coverage-guided frontier expansion.
    Guided,
}

impl SearchStrategyArg {
    pub(crate) fn engine_strategy(self) -> crucible_engine::SearchStrategy {
        match self {
            Self::Bfs => crucible_engine::SearchStrategy::BreadthFirst,
            Self::Dfs => crucible_engine::SearchStrategy::DepthFirst,
            Self::Guided => crucible_engine::SearchStrategy::CoverageGuided,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Bfs => "bfs",
            Self::Dfs => "dfs",
            Self::Guided => "guided",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum SearchOnViolationArg {
    /// Stop at the first counterexample.
    #[default]
    Stop,
    /// Collect counterexamples within the budget.
    Collect,
}

impl SearchOnViolationArg {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Collect => "collect",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum FuzzCoverageArg {
    /// Use black-box basic-block coverage feedback.
    #[default]
    BasicBlock,
}

impl FuzzCoverageArg {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::BasicBlock => "basic-block",
        }
    }
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignTriageRouteArgs {
    /// Connected campaign service socket.
    #[arg(long, value_name = "path", required = true)]
    pub(crate) campaign_socket: PathBuf,
    /// Authenticated campaign principal.
    #[arg(long, value_name = "principal", required = true)]
    pub(crate) principal: String,
    #[command(flatten)]
    pub(crate) campaign: CampaignTriageArgs,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum TriagePolicyArg {
    /// Coarse failure-signature grouping.
    Coarse,
    /// Default failure-signature grouping.
    #[default]
    Default,
    /// Fine failure-signature grouping.
    Fine,
    /// Exact failure-signature grouping.
    Exact,
}

impl TriagePolicyArg {
    pub(crate) fn policy(self) -> crucible_engine::SignaturePolicy {
        match self {
            Self::Coarse => crucible_engine::SignaturePolicy::coarse(),
            Self::Default => crucible_engine::SignaturePolicy::default_policy(),
            Self::Fine => crucible_engine::SignaturePolicy::fine(),
            Self::Exact => crucible_engine::SignaturePolicy::exact(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum TriageMinimizeArg {
    /// Skip minimization and report representatives unchanged.
    None,
    /// Minimize the content-address-least representative per cluster.
    #[default]
    Representative,
    /// Minimize the selected representative for every cluster.
    All,
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
#[command(group(
    ArgGroup::new("debug_coordinate")
        .args(["at", "at_event", "at_failure", "at_checkpoint"])
        .multiple(false)
), group(
    ArgGroup::new("debug_target")
        .args(["target", "session"])
        .required(true)
        .multiple(false)
))]
pub(crate) struct DebugArgs {
    /// Attach to this artifact or savepoint.
    #[arg(value_name = "ARTIFACT|SAVEPOINT", conflicts_with = "session")]
    pub(crate) target: Option<String>,
    /// Attach to a running daemon session by id:epoch:64-lowercase-hex-seed.
    #[arg(long, value_name = "SESSION")]
    pub(crate) session: Option<String>,
    /// Open at a virtual-time or node-icount coordinate.
    #[arg(long, value_name = "COORD")]
    pub(crate) at: Option<String>,
    /// Open at this event-log sequence.
    #[arg(long, value_name = "SEQ")]
    pub(crate) at_event: Option<u64>,
    /// Open at the recorded failure point.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) at_failure: bool,
    /// Open at this checkpoint content address.
    #[arg(long, value_name = "HASH")]
    pub(crate) at_checkpoint: Option<String>,
    /// Attach this node's gdbstub.
    #[arg(long, value_name = "ID")]
    pub(crate) node: Option<String>,
    /// Listen for gdb-protocol clients here.
    #[arg(long, value_name = "ADDR")]
    pub(crate) gdb_listen: Option<String>,
    /// Keep the canonical run read-only.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with = "allow_mutate")]
    pub(crate) read_only: bool,
    /// Authorize an explicit non-canonical debug fork.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) allow_mutate: bool,
    /// Bound reverse-step replay distance.
    #[arg(long, value_name = "N")]
    pub(crate) checkpoint_stride: Option<u64>,
    /// Record the non-canonical guest channel to a new transcript file.
    #[arg(long, value_name = "PATH")]
    pub(crate) record_transcript: Option<PathBuf>,
    /// Fail when the guest agent produces no response for this duration.
    #[arg(long, value_name = "dur")]
    pub(crate) guest_idle_timeout: Option<String>,
    /// Maximum guest channel transcript size in bytes.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_transcript_bytes: Option<u64>,
    /// Wall-clock timeout while waiting for local debug session startup.
    #[arg(long, value_name = "DURATION")]
    pub(crate) startup_timeout: Option<String>,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(subcommand)]
    pub(crate) verb: Option<DebugVerbArgs>,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum DebugVerbArgs {
    /// Open the mediated gdbstub channel.
    AttachGdb,
    /// Explicitly fork a non-canonical whole-world debug branch.
    ForkDebug,
    /// Move to another debug coordinate.
    Goto {
        /// Virtual-time, event-log, or node-icount coordinate.
        coord: String,
    },
    /// Step backward by one deterministic grain.
    ReverseStep {
        /// Reverse-step grain.
        #[arg(value_enum)]
        grain: DebugStepGrainArg,
    },
    /// Continue backward to a matching condition.
    ReverseContinue {
        /// Condition expression.
        condition: String,
    },
    /// Execute an argv-based command through the guest debug agent.
    Exec {
        /// Program and arguments, without shell parsing.
        #[arg(required = true, trailing_var_arg = true)]
        argv: Vec<String>,
    },
    /// Open an interactive command on a guest PTY.
    Pty {
        /// Initial terminal columns.
        #[arg(long, default_value_t = 80)]
        columns: u16,
        /// Initial terminal rows.
        #[arg(long, default_value_t = 24)]
        rows: u16,
        /// Program and arguments, without shell parsing.
        #[arg(required = true, trailing_var_arg = true)]
        argv: Vec<String>,
    },
    /// Bridge stdin/stdout to the guest agent's configured SSH server.
    Ssh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum DebugStepGrainArg {
    /// Instruction-scale coordinate (`icount -> icount - 1`).
    Instruction,
    /// Schedule decision (`schedule.len() - 1`).
    Decision,
    /// Scheduler quantum.
    Quantum,
    /// Event-log entry.
    Event,
    /// Assertion-state transition.
    Assertion,
    /// Timer event.
    Timer,
}

impl DebugStepGrainArg {
    pub(crate) fn reverse_grain(self) -> crucible_engine::DebugReverseStepGrain {
        match self {
            Self::Instruction => crucible_engine::DebugReverseStepGrain::Instruction,
            Self::Decision => crucible_engine::DebugReverseStepGrain::Decision,
            Self::Quantum => crucible_engine::DebugReverseStepGrain::Quantum,
            Self::Event => crucible_engine::DebugReverseStepGrain::Event,
            Self::Assertion => crucible_engine::DebugReverseStepGrain::Assertion,
            Self::Timer => crucible_engine::DebugReverseStepGrain::Timer,
        }
    }
}

#[derive(Args, Debug, PartialEq, Eq)]
#[command(group(
    ArgGroup::new("serve_listener")
        .args(["listen", "campaign_socket"])
        .required(true)
        .multiple(true)
))]
pub(crate) struct ServeArgs {
    /// Address to bind the API on.
    #[arg(long, value_name = "addr")]
    pub(crate) listen: Option<String>,
    /// Concurrency cap on live sessions.
    #[arg(long, value_name = "n")]
    pub(crate) max_sessions: Option<usize>,
    /// Host sessions with the packaged production QEMU lifecycle.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) production_qemu: bool,
    /// Cap production-QEMU RUNs at this exact simulation-tick interval.
    #[arg(long, value_name = "ticks")]
    pub(crate) qemu_rendezvous_ticks: Option<u64>,
    /// Limit the number of scheduler quanta in a production-QEMU session.
    #[arg(long, value_name = "n")]
    pub(crate) qemu_quantum_budget: Option<u64>,
    /// Accept only read-only API calls (query/watch); no mutate.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) read_only: bool,
    /// Server certificate chain for authenticated remote access.
    #[arg(long, value_name = "path")]
    pub(crate) tls_cert: Option<PathBuf>,
    /// Server private key for authenticated remote access.
    #[arg(long, value_name = "path")]
    pub(crate) tls_key: Option<PathBuf>,
    /// CA certificate used to authenticate remote clients.
    #[arg(long, value_name = "path")]
    pub(crate) client_ca: Option<PathBuf>,
    /// Permit cleartext access on this explicitly trusted bind address.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) trusted_unauthenticated_bind: bool,
    /// Map a client certificate fingerprint to debugger capabilities.
    #[arg(long, value_name = "sha256=capability,...")]
    pub(crate) debug_role: Vec<String>,
    /// Host the local CampaignService on this managed Unix socket.
    #[arg(long, value_name = "path")]
    pub(crate) campaign_socket: Option<PathBuf>,
    /// Retain local campaign objects and refs below this existing directory.
    #[arg(long, value_name = "path", requires = "campaign_socket")]
    pub(crate) campaign_state: Option<PathBuf>,
    /// Load the strict local campaign peer policy from this file.
    #[arg(long, value_name = "path", requires = "campaign_socket")]
    pub(crate) campaign_policy: Option<PathBuf>,
    /// Load a strict composed campaign repository-store deployment.
    #[arg(long, value_name = "path", requires = "campaign_socket")]
    pub(crate) campaign_store: Option<PathBuf>,
    /// Run bounded campaign-store maintenance at this fixed cadence.
    #[arg(
        long,
        value_name = "milliseconds",
        requires = "campaign_store",
        conflicts_with = "read_only"
    )]
    pub(crate) campaign_maintenance_interval_ms: Option<u64>,
    /// Complete at most this many write-back transfers per maintenance pass.
    #[arg(long, value_name = "n", requires = "campaign_maintenance_interval_ms")]
    pub(crate) campaign_maintenance_write_back_transfers: Option<u32>,
    /// Visit at most this many S3 leaves per maintenance pass.
    #[arg(long, value_name = "n", requires = "campaign_maintenance_interval_ms")]
    pub(crate) campaign_maintenance_s3_nodes: Option<u16>,
    /// Abort at most this many unfinished uploads per visited S3 leaf.
    #[arg(long, value_name = "n", requires = "campaign_maintenance_interval_ms")]
    pub(crate) campaign_maintenance_s3_uploads: Option<u16>,
    /// Load distinct planner/debugger component authority keys from this file.
    #[arg(long, value_name = "path", requires = "campaign_socket")]
    pub(crate) campaign_component_authority: Option<PathBuf>,
    /// Import verified campaign creation artifacts before binding the socket.
    #[arg(
        long,
        value_name = "path",
        requires = "campaign_socket",
        conflicts_with = "read_only"
    )]
    pub(crate) campaign_import_manifest: Vec<PathBuf>,
    /// Attach the packaged planner and an authenticated local executor to a campaign.
    #[arg(
        long,
        value_name = "name",
        requires_all = [
            "campaign_socket",
            "campaign_component_authority"
        ],
        conflicts_with = "read_only"
    )]
    pub(crate) campaign_runtime: Vec<String>,
    /// Attach every authenticated campaign in the bounded local catalog.
    #[arg(
        long,
        requires_all = [
            "campaign_socket",
            "campaign_component_authority",
            "campaign_packaged_executor"
        ],
        conflicts_with_all = ["campaign_runtime", "read_only"]
    )]
    pub(crate) campaign_runtime_all: bool,
    /// Connect one attached campaign runtime to this owner-only Unix socket;
    /// repeat in runtime order unless a packaged pool shares one endpoint.
    #[arg(
        long,
        value_name = "path",
        requires = "campaign_socket",
        conflicts_with = "read_only"
    )]
    pub(crate) campaign_executor_socket: Vec<PathBuf>,
    /// Start one scenario-catalogued packaged QEMU pool, optionally from a deployment file.
    #[arg(
        long,
        value_name = "path",
        num_args = 0..=1,
        requires_all = [
            "campaign_socket",
            "campaign_component_authority"
        ],
        conflicts_with = "read_only"
    )]
    pub(crate) campaign_packaged_executor: Option<Option<PathBuf>>,
    /// Set the managed campaign socket's Unix permission bits in octal.
    #[arg(
        long,
        value_name = "octal",
        default_value = "600",
        requires = "campaign_socket",
        value_parser = parse_campaign_socket_mode
    )]
    pub(crate) campaign_socket_mode: u32,
    /// Graceful HTTP/2 shutdown drain timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    pub(crate) shutdown_drain_timeout_ms: Option<u64>,
    #[command(flatten)]
    pub(crate) guest_assets: GuestAssetArgs,
    #[command(flatten)]
    pub(crate) execution_limits: ExecutionLimitsArgs,
    #[command(flatten)]
    pub(crate) resource_limits: UnprivilegedResourceLimitsArgs,
}

pub(crate) fn parse_campaign_socket_mode(value: &str) -> Result<u32, String> {
    let digits = value.strip_prefix("0o").unwrap_or(value);
    u32::from_str_radix(digits, 8)
        .map_err(|_| String::from("campaign socket mode must be an octal integer"))
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CompletionsArgs {
    /// Select completion shell.
    #[arg(value_enum)]
    pub(crate) shell: Shell,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct ScenarioArgs {
    #[command(subcommand)]
    pub(crate) command: ScenarioCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum ScenarioCommand {
    /// Compute canonical content-hash IDs and emit sealed v9 scenario TOML.
    Seal(ScenarioSealArgs),
    /// Strictly verify a sealed v9 scenario TOML file and report its canonical IDs.
    Validate(ScenarioValidateArgs),
}

#[derive(Args, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScenarioSealArgs {
    /// Input scenario TOML file, or `-` to read from stdin.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
    /// Write sealed scenario TOML to this path instead of stdout.
    #[arg(short = 'o', long, value_name = "PATH", conflicts_with = "in_place")]
    pub(crate) out: Option<PathBuf>,
    /// Atomically overwrite the input file in place.
    #[arg(short = 'i', long, action = ArgAction::SetTrue, conflicts_with = "out")]
    pub(crate) in_place: bool,
    /// Hash this guest kernel file with BLAKE3 and set `kernel` on every VM node.
    #[arg(long, value_name = "PATH")]
    pub(crate) kernel: Option<PathBuf>,
    /// Hash this root image file with BLAKE3 and set `root_image` on every VM node.
    #[arg(long, value_name = "PATH")]
    pub(crate) root_image: Option<PathBuf>,
    /// Hash this initrd file with BLAKE3 and set `initrd` on every VM node.
    #[arg(long, value_name = "PATH")]
    pub(crate) initrd: Option<PathBuf>,
    /// Hash and set `kernel` for one named VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_kernel: Vec<String>,
    /// Hash and set `root_image` for one named VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_root_image: Vec<String>,
    /// Hash and set `initrd` for one named VM node (`NODE=PATH`, repeatable).
    #[arg(long, value_name = "NODE=PATH", action = ArgAction::Append)]
    pub(crate) node_initrd: Vec<String>,
    /// Fill unset --kernel/--root-image/--initrd from CRUCIBLE_* environment variables.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) use_env_assets: bool,
    /// Hash a block disk image for one `block` I/O node (`IO_NODE=PATH`, repeatable); also stores into --store when set.
    #[arg(long, value_name = "IO_NODE=PATH", action = ArgAction::Append)]
    pub(crate) block_artifact: Vec<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct ScenarioValidateArgs {
    /// Sealed scenario TOML file, or `-` to read from stdin.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
}
