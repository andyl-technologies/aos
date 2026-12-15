//! `crucible` is the CLI entry point for the Crucible control plane.
//! This L4 binary crate remains a thin client over the control, session, and
//! campaign-service APIs.
//!
//! Module map: the binary root owns argument dispatch, while command modules
//! remain transport clients over the session, API, and campaign-service crates.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

#[macro_use]
#[cfg(any(test, feature = "test-double"))]
mod quantum_loop_method;
mod host_boundary;
mod portable_artifact_constants;

use portable_artifact_constants::*;

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::error::Error;
use std::fmt;
use std::fs;
use std::future::Future;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use clap::{ArgAction, ArgGroup, Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use crucible_control_api::{
    AttachRequest, CONTROL_PROTOCOL_VERSION, CommandResultStatus, CreateSessionRequest,
    DestroySessionRequest, RPC_PROTOCOL_BUILD, RPC_PROTOCOL_MAJOR, RPC_PROTOCOL_MINOR,
    RPC_PROTOCOL_PATCH, ResumeSessionRequest, SendRequest, SessionRef,
};
use crucible_control_client::{ControlClient, RpcControlClient, RpcEndpoint, RpcMutualTlsConfig};
#[cfg(any(test, feature = "test-double"))]
use crucible_control_server::QuiescentLifecycleLoop;
use crucible_control_server::{
    DebugAuthorizationPolicy, InProcessLifecycleClient, LifecycleControlPlane, LifecycleServerMode,
    SessionLifetimeRetention, mutual_tls_acceptor_from_pem,
    serve_shared_lifecycle_http2_mtls_with_mode_until_shutdown,
    serve_shared_lifecycle_http2_with_debug_policy_until_shutdown,
};
use crucible_session::engine as crucible_model;
use crucible_session::engine as crucible_engine;
#[cfg(test)]
use crucible_session::engine::QuantumLoop as EngineLoop;
#[cfg(any(test, feature = "test-double"))]
use crucible_session::engine::SearchDiscoveredFailure;
#[cfg(any(test, feature = "test-double"))]
use crucible_session::engine::{MaterializationPolicy, MaterializationTrigger};
use crucible_session::validation::{
    ValidationDag, ValidationDagStoreError, recorded_checkpoint_for_configuration,
    validation_dag_with_baked_genesis,
};
use crucible_session::{
    BreakpointDisposition, BreakpointId, BreakpointSpec, CommandReply, DebugCapability, DebugRole,
    EngineSnapshot, LiveStateKind, OutcomeKind, QueryKind, QueryResult, SessionCommand,
    SessionCommandKind, StepMode,
    engine::{
        Checkpoint, CheckpointKind, DagStore, MemoryDagStore, RecordedAssertionLog, Schedule,
        SearchRetainedLogAssertionEvidence, SimDuration, VirtualTime,
    },
};
#[cfg(test)]
use crucible_session::{BreakpointFiring, EngineState, Outcome};
#[cfg(any(test, feature = "test-double"))]
mod test_double_imports;
use serde::Deserialize;
#[cfg(any(test, feature = "test-double"))]
use test_double_imports::*;

const REPRODUCTION_ARTIFACT_SCHEMA: &str = "crucible.reproduction-artifact.v4";
const REPRODUCTION_ARTIFACT_MEDIA_TYPE: &str = "application/vnd.crucible.reproduction+text";
const MODEL_REPRODUCTION_ARTIFACT_MEDIA_TYPE: &str =
    "application/vnd.crucible.model-reproduction+binary";
const MODEL_REPLAY_STATE_MEDIA_TYPE: &str = "application/vnd.crucible.model-replay-state+text";
const LIVE_QEMU_REPLAY_CONTRACT_MEDIA_TYPE: &str =
    "application/vnd.crucible.live-qemu-replay-contract.v5+text";
const LIVE_QEMU_EVENT_STREAM_MEDIA_TYPE: &str =
    "application/vnd.crucible.live-qemu-event-stream.v1+bytes";
const LIVE_QEMU_FINGERPRINT_STREAM_MEDIA_TYPE: &str =
    "application/vnd.crucible.live-qemu-fingerprint-stream.v1+bytes";
const LIVE_QEMU_RESOLVED_EFFECT_TRACE_MEDIA_TYPE: &str =
    "application/vnd.crucible.resolved-effect-trace.v1+cbor";
const CAMPAIGN_REPLAY_CLOSURE_MEDIA_TYPE: &str =
    "application/vnd.crucible.campaign-replay-closure.v1+binary";
const LIFECYCLE_ARTIFACT_BUNDLE_MEDIA_TYPE: &str =
    "application/vnd.crucible.lifecycle-artifact-bundle.v1+binary";
const SIGNAL_MUTATION_PROVENANCE_MEDIA_TYPE: &str =
    "application/vnd.crucible.signal-mutation-provenance.v1+json";
const REPLAY_SCHEDULE_PREFIX_PROOF_SCHEMA: &str = "crucible.replay.schedule-prefix-proof.v1";
const SEARCH_SCHEDULE_NAMED_TRUTHS_SCHEMA: &str = "crucible.search-schedule-named-truths.v1";
const SEARCH_SCHEDULE_NAMED_TRUTHS_MEDIA_TYPE: &str =
    "application/vnd.crucible.search-schedule-named-truths+toml";
const SEARCH_RETAINED_EVIDENCE_SCHEMA: &str = "crucible.search-retained-evidence.v1";
const SEARCH_RETAINED_EVIDENCE_MEDIA_TYPE: &str =
    "application/vnd.crucible.search-retained-evidence+toml";
const CRUCIBLE_SEED_ENV: &str = "CRUCIBLE_SEED";
const CRUCIBLE_QEMU_ENV: &str = "CRUCIBLE_QEMU";
const CRUCIBLE_PLUGIN_ENV: &str = "CRUCIBLE_PLUGIN";
const CRUCIBLE_AOS_QEMU_ENV: &str = "CRUCIBLE_AOS_QEMU";
const CRUCIBLE_AOS_PLUGIN_ENV: &str = "CRUCIBLE_AOS_PLUGIN";
const CRUCIBLE_QEMU_PLUGIN_ABI_PREFIX: &str = "crucible-shmem-abi-v";
const CLI_TLS_PEM_MAX_BYTES: usize = 1024 * 1024;
#[cfg(any(test, feature = "test-double"))]
const CLI_MANIFEST_MAX_BYTES: usize = 4 * 1024 * 1024;
const CLI_SCENARIO_MAX_BYTES: usize = 16 * 1024 * 1024;
const CLI_ARTIFACT_MAX_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_SELFTEST_RUNS: usize = 5;

fn fs_error_to_io(error: aos_fs::FsError) -> io::Error {
    match error {
        aos_fs::FsError::Io { source, .. } => source,
        other => io::Error::new(io::ErrorKind::InvalidData, other),
    }
}

fn read_cli_regular_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>, io::Error> {
    aos_fs::read_regular(path, aos_fs::RegularReadOptions::follow(max_bytes))
        .map_err(fs_error_to_io)
}

#[cfg(any(test, feature = "test-double"))]
fn read_cli_regular_string(path: &Path, max_bytes: usize) -> Result<String, io::Error> {
    aos_fs::read_regular_to_string(path, aos_fs::RegularReadOptions::follow(max_bytes))
        .map_err(fs_error_to_io)
}
#[cfg(any(test, feature = "test-double"))]
const BACKEND_VALUE_NAME: &str = "auto|qemu|double";
#[cfg(not(any(test, feature = "test-double")))]
const BACKEND_VALUE_NAME: &str = "auto|qemu";
#[cfg(test)]
const SAVE_DOUBLE_ASSERTION_VIOLATION: &str = "no-split-brain";
#[cfg(test)]
const SAVE_DOUBLE_GUEST_MARKER: &str = "compaction-started";
const REAL_QEMU_SELFTEST_GATES: &[&str] = &[
    "gate:single-vm-fingerprint",
    "gate:any-guest",
    "gate:qemu-inert",
];
const CANONICAL_GATE_NAMES: &[&str] = &[
    "gate:harness-lint",
    "gate:license-boundary",
    "gate:layer0-determinism",
    "gate:single-vm-fingerprint",
    "gate:layer1-injection",
    "gate:content-address",
    "gate:campaign-model",
    "gate:replay-oracle",
    "gate:divergence-bisect",
    "gate:scheduler-liveness",
    "gate:control-responsive",
    "gate:any-guest",
    "gate:qemu-inert",
    "gate:abi-conformance",
    "gate:typed-choice",
    "gate:patch-microtests",
    "gate:adversarial-determinism",
    "gate:e2e-determinism",
    "gate:campaign-statistics",
    "gate:basic-block-coverage",
    "gate:checkpoint-materialization",
    "gate:state-space-search",
    "gate:perf-bench",
    "gate:fleet-equivalence",
    "gate:campaign-continuity",
    "gate:production-rust-plugin-flight",
    "gate:signal-fault-system",
];

#[derive(Parser, Debug, PartialEq, Eq)]
#[command(
    name = "crucible",
    version,
    about = "Run and inspect Crucible simulations.",
    disable_help_subcommand = true
)]
struct Cli {
    /// Root entropy. Overrides CRUCIBLE_SEED.
    #[arg(long, value_name = "u64|hex", global = true)]
    seed: Option<String>,
    /// Local backend. Default: auto.
    #[arg(
        long,
        value_enum,
        value_name = BACKEND_VALUE_NAME,
        default_value_t = Backend::Auto,
        global = true
    )]
    backend: Backend,
    /// Talk to a daemon instead of running in-process.
    #[arg(long, value_name = "addr", global = true)]
    daemon: Option<String>,
    /// CA certificate used to authenticate an HTTPS daemon.
    #[arg(long, value_name = "path", global = true, requires = "daemon")]
    daemon_ca: Option<PathBuf>,
    /// Client certificate chain presented to an HTTPS daemon.
    #[arg(long, value_name = "path", global = true, requires = "daemon")]
    daemon_cert: Option<PathBuf>,
    /// Client private key presented to an HTTPS daemon.
    #[arg(long, value_name = "path", global = true, requires = "daemon")]
    daemon_key: Option<PathBuf>,
    /// Permit an unauthenticated daemon endpoint on a trusted network.
    #[arg(long, action = ArgAction::SetTrue, global = true, requires = "daemon")]
    trusted_unauthenticated_daemon: bool,
    /// Patched QEMU system binary. Else discovered.
    #[arg(long, value_name = "path", global = true)]
    qemu: Option<PathBuf>,
    /// crucible-qemu-plugin cdylib (12, 26). Else discovered.
    #[arg(long, value_name = "path", global = true)]
    plugin: Option<PathBuf>,
    /// Content-addressed store root (06, 07). Else default.
    #[arg(long, value_name = "path", global = true)]
    store: Option<PathBuf>,
    /// Guarded local campaign-executor deployment capability.
    #[arg(long, value_name = "PATH", global = true)]
    campaign_deployment: Option<PathBuf>,
    /// Trace/report render format. Default: table on a terminal, otherwise jsonl.
    #[arg(
        long,
        value_enum,
        value_name = "jsonl|json|table|markdown",
        global = true
    )]
    format: Option<OutputFormat>,
    /// Write the event-log stream here. Default: stdout.
    #[arg(long, value_name = "path", global = true)]
    trace: Option<PathBuf>,
    /// Where failure artifacts are written. Default: ./.crucible.
    #[arg(
        long,
        value_name = "path",
        default_value = "./.crucible",
        global = true
    )]
    artifact_dir: PathBuf,
    /// Increase log verbosity (repeatable: -vv).
    #[arg(short = 'v', long, action = ArgAction::Count, global = true)]
    verbose: u8,
    /// Suppress non-essential output.
    #[arg(short = 'q', long, action = ArgAction::SetTrue, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    pub(crate) fn local_developer_mode(&self) -> bool {
        match &self.command {
            Commands::Run(args) => args.local,
            Commands::Verify(args) => args.local,
            Commands::Save(args) => args.local,
            Commands::Resume(args) => args.local,
            Commands::Replay(args) => args.local,
            Commands::Search(args) => args.local,
            Commands::Fuzz(args) => args.local,
            Commands::Debug(args) => args.local,
            Commands::Selftest(_)
            | Commands::Triage(_)
            | Commands::Serve(_)
            | Commands::Campaign(_)
            | Commands::Store(_)
            | Commands::Completions(_) => false,
        }
    }

    pub(crate) fn custody_tier(&self) -> crucible_daemon::QemuProcessIsolationTier {
        if self.local_developer_mode() {
            crucible_daemon::QemuProcessIsolationTier::LocalDeveloperUnprivileged
        } else {
            crucible_daemon::QemuProcessIsolationTier::ProductionGuarded
        }
    }

    pub(crate) fn validate_local_mode_conflicts(&self) -> Result<(), CliError> {
        if !self.local_developer_mode() {
            return Ok(());
        }
        if self.campaign_deployment.is_some() {
            return Err(usage_error(
                "--local cannot be combined with --campaign-deployment",
            ));
        }
        if self.daemon.is_some() {
            return Err(usage_error("--local cannot be combined with --daemon"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum Backend {
    /// Discover the best local backend.
    #[default]
    Auto,
    /// Use patched QEMU locally.
    Qemu,
    /// Use the in-process test double.
    #[cfg(any(test, feature = "test-double"))]
    Double,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    /// Emit newline-delimited JSON.
    #[default]
    Jsonl,
    /// Emit one JSON document.
    Json,
    /// Emit a human-readable table.
    Table,
    /// Emit Markdown.
    Markdown,
}

impl OutputFormat {
    fn is_machine_readable(self) -> bool {
        matches!(self, Self::Jsonl | Self::Json)
    }

    fn triage_report_format(self) -> crucible_engine::FailureClusterReportFormat {
        match self {
            Self::Jsonl => crucible_engine::FailureClusterReportFormat::JsonLines,
            Self::Json => crucible_engine::FailureClusterReportFormat::Json,
            Self::Table => crucible_engine::FailureClusterReportFormat::Table,
            Self::Markdown => crucible_engine::FailureClusterReportFormat::Markdown,
        }
    }
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
enum Commands {
    /// Run a scenario to completion (local or via a daemon).
    Run(RunArgs),
    /// Prove determinism: run N times, diff fingerprints + causal logs.
    Verify(VerifyArgs),
    /// Run the packaged determinism gates.
    Selftest(SelftestArgs),
    /// Run to a savepoint and export it as a resumable checkpoint.
    Save(SaveArgs),
    /// Resume a run from a checkpoint or savepoint.
    Resume(ResumeArgs),
    /// Replay a reproduction artifact, bit-identically.
    Replay(ReplayArgs),
    /// Drive state-space search over the schedule space.
    Search(SearchArgs),
    /// Coverage-guided fuzzing over a scenario family.
    Fuzz(FuzzArgs),
    /// Cluster, dedup, and minimize discovered failures.
    Triage(CampaignTriageRouteArgs),
    /// Open the time-travel debugger.
    Debug(DebugArgs),
    /// Run the daemon hosting the API.
    Serve(ServeArgs),
    /// Inspect and control a lazy campaign through the local daemon.
    Campaign(CampaignArgs),
    /// Inspect or maintain a configured content store.
    Store(StoreArgs),
    /// Generate shell completions.
    Completions(CompletionsArgs),
}

#[path = "cli_args/campaign.rs"]
mod cli_args_campaign;
#[path = "cli_args/campaign_ops.rs"]
mod cli_args_campaign_ops;
#[path = "cli_args/commands.rs"]
mod cli_args_commands;
#[path = "cli_args/dispatch_plan.rs"]
mod cli_args_dispatch_plan;
#[path = "cli_args/formal_oracle.rs"]
mod cli_args_formal_oracle;
#[path = "cli_args/guest_assets.rs"]
mod cli_args_guest_assets;

use cli_args_campaign::*;
use cli_args_campaign_ops::*;
use cli_args_commands::*;
use cli_args_dispatch_plan::*;
use cli_args_formal_oracle::*;
use cli_args_guest_assets::*;

#[path = "cli/artifact.rs"]
mod cli_artifact;
#[path = "cli/backend.rs"]
mod cli_backend;
#[path = "cli/campaign.rs"]
mod cli_campaign;
#[path = "cli/verify_serve/campaign_import.rs"]
mod cli_campaign_import;
#[path = "cli/verify_serve/campaign_store.rs"]
mod cli_campaign_store;
#[path = "cli/control.rs"]
mod cli_control;
#[path = "cli/dispatch.rs"]
mod cli_dispatch;
#[path = "cli/exploration.rs"]
mod cli_exploration;
#[path = "cli/output.rs"]
mod cli_output;
#[path = "cli/planning.rs"]
mod cli_planning;
#[path = "cli/replay.rs"]
mod cli_replay;
#[path = "cli/report.rs"]
mod cli_report;
#[path = "cli/resume.rs"]
mod cli_resume;
#[path = "cli/run_save.rs"]
mod cli_run_save;
#[path = "cli/campaign/gc.rs"]
mod cli_store;
#[path = "cli/campaign/maintenance.rs"]
mod cli_store_maintenance;
#[path = "cli/store_repair.rs"]
mod cli_store_repair;
#[path = "cli/campaign/transform.rs"]
mod cli_store_transform;
#[path = "cli/triage_debug.rs"]
mod cli_triage_debug;
#[path = "cli/verify_serve.rs"]
mod cli_verify_serve;

use cli_artifact::*;
use cli_backend::*;
use cli_campaign::*;
use cli_control::*;
use cli_dispatch::*;
use cli_exploration::*;
use cli_output::*;
use cli_planning::*;
use cli_replay::*;
use cli_report::*;
use cli_resume::*;
use cli_run_save::*;
use cli_store::*;
use cli_triage_debug::*;
use cli_verify_serve::*;

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
