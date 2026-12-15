//! Campaign, store, archive, and fixture CLI argument definitions.

use super::*;

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignArgs {
    /// Connected daemon socket; omitted for offline authoring, validation, and archival.
    #[arg(long, value_name = "path")]
    pub(crate) socket: Option<PathBuf>,
    /// Authenticated principal; omitted for offline authoring, validation, and archival.
    #[arg(long, value_name = "principal")]
    pub(crate) principal: Option<String>,
    /// Wall-clock read timeout for campaign service RPCs.
    #[arg(long, value_name = "DURATION")]
    pub(crate) rpc_read_timeout: Option<String>,
    /// Wall-clock write timeout for campaign service RPCs.
    #[arg(long, value_name = "DURATION")]
    pub(crate) rpc_write_timeout: Option<String>,
    /// Maximum pages followed across paginated campaign queries.
    #[arg(long, value_name = "N")]
    pub(crate) max_pages: Option<u32>,
    /// Maximum aggregate entries collected across paginated campaign queries.
    #[arg(long, value_name = "N")]
    pub(crate) max_aggregate_entries: Option<usize>,
    #[command(subcommand)]
    pub(crate) command: CampaignCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignCommand {
    /// Generate executable, verifier-backed campaign reference fixtures.
    Fixture(CampaignFixtureArgs),
    /// Validate strict campaign import manifests without opening repository state.
    ValidateImport(CampaignValidateImportArgs),
    /// Authenticate a named campaign or validate one canonical policy file.
    Validate(CampaignValidateArgs),
    /// Compile canonical scenario TOML into an importable genesis bundle.
    Scenario(CampaignScenarioArgs),
    /// Compile a canonical non-genesis schedule into an importable configuration bundle.
    Configuration(CampaignConfigurationArgs),
    /// Compile strict human-authored decisions into canonical Schedule V5 bytes.
    Schedule(CampaignScheduleArgs),
    /// Compile strict human-authored campaign policy manifests.
    Policy(CampaignPolicyArgs),
    /// Compile strict human-authored campaign lineage manifests.
    Lineage(CampaignLineageArgs),
    /// Plan, transfer, or inspect one authenticated offline campaign archive.
    Archive(CampaignArchiveArgs),
    /// Create a named campaign from canonical imported lineage and policy records.
    Create(CampaignCreateArgs),
    /// List authenticated current campaign heads.
    List(CampaignListArgs),
    /// Attach one live runtime to a local executor endpoint.
    Attach(CampaignAttachArgs),
    /// Derive a new named campaign from one exact source snapshot.
    Derive(CampaignDeriveArgs),
    /// Submit one finite additive operator branch request.
    Branch(CampaignBranchArgs),
    /// Print the current authenticated campaign head and lifecycle state.
    Status(CampaignStatusArgs),
    /// Report snapshot-bound outcomes, exploration state, and estimator evidence.
    Report(CampaignReportArgs),
    /// Return the latest coalesced head after an optional snapshot cursor.
    Watch(CampaignWatchArgs),
    /// Inspect one exact historical campaign snapshot.
    Snapshot(CampaignSnapshotArgs),
    /// Compare two exact historical campaign snapshots.
    Compare(CampaignCompareArgs),
    /// Explain one exact choice and frontier-request basis.
    Explain(CampaignExplainArgs),
    /// Explain one exact finding and its reproduction basis.
    ExplainFinding(CampaignFindingExplainArgs),
    /// Explain one exact attempt, proposal, and completion basis.
    ExplainAttempt(CampaignAttemptExplainArgs),
    /// Replay a completed next-choice attempt to an exact pending-choice checkpoint.
    CaptureAttempt(CampaignCaptureAttemptArgs),
    /// Inspect the authenticated outcome and retained root of one capture.
    CaptureStatus(CampaignCaptureStatusArgs),
    /// Admit an exact-source continuation from a Ready capture.
    SelectCapture(CampaignSelectCaptureArgs),
    /// Rank candidates or policy epochs across an authenticated planner-step chain.
    Rankings(CampaignRankingsArgs),
    /// Read one authenticated page from the temporal graph.
    Graph(CampaignPageArgs),
    /// Inspect one exact object named by the authenticated graph.
    GraphObject(CampaignGraphObjectArgs),
    /// Read one authenticated page of discovered choice opportunities.
    Choices(CampaignPageArgs),
    /// Read authenticated execution bases and additional causes for one branch request.
    RequestAttempts(CampaignRequestAttemptsArgs),
    /// Inspect one declaration or domain named by an authenticated choice.
    ChoiceObject(CampaignChoiceObjectArgs),
    /// Encode a complete named atomic group tuple for `campaign branch --value`.
    ChoiceValue(CampaignChoiceValueArgs),
    /// Read one authenticated page of continuation states.
    Frontier(CampaignPageArgs),
    /// Read one authenticated page of canonical failure findings.
    Findings(CampaignPageArgs),
    /// Inspect one exact branch request and its current continuation state.
    FrontierObject(CampaignFrontierObjectArgs),
    /// Replay one authenticated finding reproduction through its pure oracle.
    Replay(CampaignReplayArgs),
    /// Export or verify one authenticated finding and its native replay evidence.
    FindingBundle(CampaignFindingBundleArgs),
    /// Project and minimize the authenticated findings retained by one snapshot.
    Triage(CampaignTriageArgs),
    /// Open an authenticated retained finding checkpoint in the debug relay.
    Debug(CampaignDebugArgs),
    /// Begin issuing work for a newly created campaign.
    Start(CampaignMutationBasisArgs),
    /// Begin or resume issuing campaign work.
    Resume(CampaignMutationBasisArgs),
    /// Pause new work under an explicit active-attempt policy.
    Pause(CampaignPauseArgs),
    /// Complete or seal a campaign.
    Stop(CampaignStopArgs),
    /// Re-enable mutation of a sealed campaign.
    Unseal(CampaignMutationBasisArgs),
    /// Grant additive proposal and attempt budget.
    Budget(CampaignBudgetArgs),
    /// Activate an imported compatible policy for future work.
    Steer(CampaignSteerArgs),
    /// Add or update one semantic configuration pin.
    Pin(CampaignPinArgs),
    /// Remove one semantic configuration pin.
    Unpin(CampaignUnpinArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignReplayArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact authenticated campaign snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact finding identity retained by the snapshot.
    #[arg(long, value_name = "FINDING", required = true)]
    pub(crate) finding: String,
    /// Replay the authenticated minimized reproduction when present.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) minimized: bool,
    /// Inject and require authenticated bounded host scheduler preemption during live QEMU replay.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with = "hash_only")]
    pub(crate) bounded_scheduler_preemption: bool,
    /// Verify only the authenticated model reproduction hash without launching QEMU.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with = "bounded_scheduler_preemption")]
    pub(crate) hash_only: bool,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignFindingBundleCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignFindingBundleCommand {
    /// Export one finding and its complete executable archive from a stopped owner.
    Export(CampaignFindingBundleExportArgs),
    /// Verify archived evidence offline; optionally reproduce in local QEMU.
    Verify(CampaignFindingBundleVerifyArgs),
    /// Open an archived exact checkpoint in a private read-only QEMU session.
    Midpoint(CampaignFindingBundleMidpointArgs),
    /// Fork a second private midpoint and prove one non-canonical register write.
    ForkWrite(CampaignFindingBundleForkWriteArgs),
    /// Execute a declared alternate choice from the imported executable archive.
    Branch(CampaignFindingBundleBranchArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleExportArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact authenticated campaign snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact finding identity retained by the snapshot.
    #[arg(long, value_name = "FINDING", required = true)]
    pub(crate) finding: String,
    /// Exact durable source campaign state directory.
    #[arg(long, value_name = "PATH", required = true)]
    pub(crate) source_state: PathBuf,
    /// Strict source peer-policy file.
    #[arg(long, value_name = "PATH", required = true)]
    pub(crate) source_policy: PathBuf,
    /// Strict source composed-store deployment file.
    #[arg(long, value_name = "PATH", required = true)]
    pub(crate) source_store: PathBuf,
    /// Maximum authenticated bytes admitted for one exact checkpoint closure.
    #[arg(long, default_value_t = 1_073_741_824, value_name = "BYTES")]
    pub(crate) maximum_checkpoint_bytes: u64,
    /// New directory for the portable finding bundle.
    #[arg(long, value_name = "DIR", required = true)]
    pub(crate) output: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleVerifyArgs {
    /// Exported finding bundle directory.
    #[arg(value_name = "DIR")]
    pub(crate) input: PathBuf,
    /// Retained replay pass and original or selected reproduction.
    #[arg(long, value_enum, default_value_t = CampaignFindingBundleRole::VerificationOriginal)]
    pub(crate) role: CampaignFindingBundleRole,
    /// Repeat the retained production boundary in a fresh local QEMU lifecycle.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) exact: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleMidpointArgs {
    /// Exported finding bundle directory.
    #[arg(value_name = "DIR")]
    pub(crate) input: PathBuf,
    /// Retained replay pass used for packaged guest and fault evidence.
    #[arg(long, value_enum, default_value_t = CampaignFindingBundleRole::VerificationOriginal)]
    pub(crate) role: CampaignFindingBundleRole,
    /// Attach this node's gdbstub at the retained midpoint.
    #[arg(long, value_name = "ID", required = true)]
    pub(crate) node: String,
    /// Maximum authenticated bytes admitted for one exact checkpoint closure.
    #[arg(long, default_value_t = 1_073_741_824, value_name = "BYTES")]
    pub(crate) maximum_checkpoint_bytes: u64,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleForkWriteArgs {
    #[command(flatten)]
    pub(crate) midpoint: CampaignFindingBundleMidpointArgs,
    /// GDB register number whose low byte is changed on the private branch.
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub(crate) register: u32,
    /// Bit mask applied to the low register byte before the write.
    #[arg(long, default_value_t = 1, value_name = "MASK")]
    pub(crate) xor_mask: u8,
    /// Keep serving the proven writable branch to a local GDB client.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) serve: bool,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFindingBundleBranchArgs {
    /// Exported finding bundle directory.
    #[arg(value_name = "DIR")]
    pub(crate) input: PathBuf,
    /// Alternate label or typed value for the first retained declared choice.
    #[arg(long, value_name = "VALUE", required = true)]
    pub(crate) value: String,
    /// New owner-only directory for the executed branch and provenance.
    #[arg(long, value_name = "DIR", required = true)]
    pub(crate) output: PathBuf,
    /// Maximum time allowed for the packaged QEMU branch to complete.
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    pub(crate) timeout_seconds: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum CampaignFindingBundleRole {
    MinimizationOriginal,
    MinimizationSelected,
    #[default]
    VerificationOriginal,
    VerificationSelected,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignTriageArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact authenticated campaign snapshot.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Select the failure-signature policy.
    #[arg(
        long,
        value_enum,
        value_name = "coarse|default|fine|exact",
        default_value_t = TriagePolicyArg::Default
    )]
    pub(crate) policy: TriagePolicyArg,
    /// Select representative minimization mode.
    #[arg(
        long,
        value_enum,
        value_name = "none|representative|all",
        default_value_t = TriageMinimizeArg::Representative
    )]
    pub(crate) minimize: TriageMinimizeArg,
    /// Write per-cluster reports here.
    #[arg(long, value_name = "dir")]
    pub(crate) report: Option<PathBuf>,
    /// Recompute signatures and fail if retained evidence drifts.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) recompute_signatures: bool,
    /// Maximum number of campaign findings collected for triage.
    #[arg(long, value_name = "N")]
    pub(crate) max_findings: Option<usize>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignDebugArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Exact historical snapshot retaining the finding and checkpoint pins.
    #[arg(long, value_name = "SNAPSHOT", required = true)]
    pub(crate) snapshot: String,
    /// Exact finding whose retained state is opened.
    #[arg(long, value_name = "FINDING", required = true)]
    pub(crate) finding: String,
    /// Attach this node's gdbstub.
    #[arg(long, value_name = "ID", required = true)]
    pub(crate) node: String,
    /// Listen for gdb-protocol clients here.
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:0")]
    pub(crate) gdb_listen: String,
    /// Fork a private non-canonical branch before exposing the GDB relay.
    #[arg(long, action = ArgAction::SetTrue)]
    pub(crate) writable: bool,
    #[command(flatten)]
    pub(crate) formal_oracle: FormalOracleArgs,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignArchiveArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignArchiveCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignArchiveCommand {
    /// Transfer one exact snapshot between stopped deployment owners.
    Transfer(CampaignArchiveTransferArgs),
    /// Authenticate one named archive in a stopped deployment.
    Inspect(CampaignArchiveInspectArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum CampaignArchiveMode {
    Metadata,
    Findings,
    Debug,
    Executable,
    Mirror,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignArchiveTransferArgs {
    /// Exact durable source campaign state directory.
    #[arg(long, value_name = "path")]
    pub(crate) source_state: PathBuf,
    /// Strict source peer-policy file.
    #[arg(long, value_name = "path")]
    pub(crate) source_policy: PathBuf,
    /// Strict source composed-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) source_store: PathBuf,
    /// Source campaign whose exact-pin selections authorize executable export.
    #[arg(long, value_name = "name")]
    pub(crate) source_campaign: String,
    /// Exact authenticated source snapshot.
    #[arg(long, value_name = "snapshot-id")]
    pub(crate) snapshot: String,
    /// Closed archive selection policy.
    #[arg(long, value_enum)]
    pub(crate) mode: CampaignArchiveMode,
    /// Additional canonical retained root; valid only for mirror archives.
    #[arg(long = "retain", value_name = "content-id")]
    pub(crate) retained_roots: Vec<String>,
    /// Exact durable destination campaign state directory.
    #[arg(long, value_name = "path")]
    pub(crate) destination_state: PathBuf,
    /// Strict destination peer-policy file.
    #[arg(long, value_name = "path")]
    pub(crate) destination_policy: PathBuf,
    /// Strict destination composed-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) destination_store: PathBuf,
    /// Destination archive ref name.
    #[arg(long, value_name = "name")]
    pub(crate) archive: String,
    /// Optional ordinary destination campaign name for an executable archive.
    #[arg(long, value_name = "name")]
    pub(crate) campaign: Option<String>,
    /// Minimum independently named durable destination placements.
    #[arg(long, default_value_t = 1, value_name = "n")]
    pub(crate) minimum_durable_placements: u16,
    /// Permit acknowledged deferred downstream destination writes.
    #[arg(long)]
    pub(crate) allow_deferred_write: bool,
    /// Maximum authenticated bytes admitted for one exact checkpoint closure.
    #[arg(long, default_value_t = 1_073_741_824, value_name = "bytes")]
    pub(crate) maximum_checkpoint_bytes: u64,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignArchiveInspectArgs {
    /// Exact durable campaign state directory.
    #[arg(long, value_name = "path")]
    pub(crate) state: PathBuf,
    /// Strict peer-policy file.
    #[arg(long, value_name = "path")]
    pub(crate) policy: PathBuf,
    /// Strict composed-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) store: PathBuf,
    /// Destination archive ref name.
    #[arg(long, value_name = "name")]
    pub(crate) archive: String,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreArgs {
    #[command(subcommand)]
    pub(crate) command: StoreCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum StoreCommand {
    /// Describe one exact admitted store graph without accessing object bytes.
    Status(StoreStatusArgs),
    /// Read and authenticate one complete object without repair or promotion.
    Ensure(StoreEnsureArgs),
    /// Authenticate every bounded physical placement in one stable generation.
    Verify(StoreVerifyArgs),
    /// Plan, cancel, or apply stopped-owner campaign-store garbage collection.
    Gc(CampaignStoreGcArgs),
    /// Plan or apply one exact physical storage transformation.
    Transform(CampaignStoreTransformArgs),
    /// Reload and validate deployment credential capabilities.
    Credentials(StoreCredentialsArgs),
    /// Reclaim unreachable incomplete physical material under a stopped owner.
    Cleanup(StoreCleanupArgs),
    /// Repair one physical copy from an independently authenticated peer.
    Repair(StoreRepairArgs),
    /// Pack a host file or directory into a canonical 9p tree in --store.
    #[command(name = "pack-9p")]
    Pack9p(StorePack9pArgs),
    /// Import a regular host file as a raw content-addressed blob in --store.
    #[command(name = "put-blob")]
    PutBlob(StorePutBlobArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StorePack9pArgs {
    /// Host file or directory to pack into a deterministic 9p FsTree.
    #[arg(value_name = "PATH")]
    pub(crate) path: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StorePutBlobArgs {
    /// Regular host file to store as a raw content-addressed blob.
    #[arg(value_name = "PATH")]
    pub(crate) path: PathBuf,
    /// Maximum regular file size in bytes admitted into the store.
    #[arg(long, value_name = "BYTES")]
    pub(crate) max_blob_bytes: Option<usize>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreCredentialsArgs {
    #[command(subcommand)]
    pub(crate) operation: StoreCredentialsCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum StoreCredentialsCommand {
    /// Reload current credential files and validate every bound capability.
    Refresh(StoreCredentialRefreshArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreCredentialRefreshArgs {
    /// Strict composed repository-store deployment file.
    #[arg(value_name = "STORE")]
    pub(crate) deployment: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreCleanupArgs {
    #[command(subcommand)]
    pub(crate) operation: StoreCleanupCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum StoreCleanupCommand {
    /// Reclaim complete and staging packs absent from the authenticated index.
    IncompletePacks(StoreIncompletePackCleanupArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreIncompletePackCleanupArgs {
    /// Exact durable campaign state directory whose owner lock must be free.
    #[arg(long, value_name = "path")]
    pub(crate) state: PathBuf,
    /// Strict owner-only campaign peer policy used by this deployment.
    #[arg(long, value_name = "path")]
    pub(crate) policy: PathBuf,
    /// Strict composed repository-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) store: PathBuf,
    /// Exact packed graph node; optional only when exactly one exists.
    #[arg(long, value_name = "node")]
    pub(crate) node: Option<String>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreVerifyArgs {
    /// Strict composed repository-store deployment file.
    #[arg(value_name = "STORE")]
    pub(crate) deployment: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreStatusArgs {
    /// Strict composed repository-store deployment file.
    #[arg(value_name = "STORE")]
    pub(crate) deployment: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreEnsureArgs {
    /// Exact canonical content ID to authenticate through the logical root.
    #[arg(value_name = "CONTENT_ID")]
    pub(crate) content: String,
    /// Strict composed repository-store deployment file.
    #[arg(long = "in", value_name = "STORE")]
    pub(crate) deployment: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StoreRepairArgs {
    #[command(subcommand)]
    pub(crate) command: StoreRepairCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum StoreRepairCommand {
    /// Restore one physical placement from an authenticated peer.
    Placement(StorePlacementRepairArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct StorePlacementRepairArgs {
    /// Exact canonical content ID to repair.
    #[arg(value_name = "CONTENT_ID")]
    pub(crate) content: String,
    /// Strict composed repository-store deployment file.
    #[arg(long = "in", value_name = "STORE")]
    pub(crate) deployment: PathBuf,
    /// Exact physical node that supplies authenticated bytes.
    #[arg(long, value_name = "NODE")]
    pub(crate) source: String,
    /// Exact physical node whose placement may be replaced.
    #[arg(long, value_name = "NODE")]
    pub(crate) target: String,
    /// Maximum logical bytes admitted into the bounded repair buffer.
    #[arg(long, value_name = "BYTES", default_value_t = 1_073_741_824)]
    pub(crate) maximum_bytes: u64,
    /// Require this campaign owner lock to be free; refuse a running service.
    #[arg(long, value_name = "PATH")]
    pub(crate) state: PathBuf,
    /// Strict owner-only campaign peer policy used by this deployment.
    #[arg(long, value_name = "PATH")]
    pub(crate) policy: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignStoreGcArgs {
    /// Exact durable campaign state directory whose owner lock must be free.
    #[arg(long, value_name = "path")]
    pub(crate) state: PathBuf,
    /// Strict owner-only campaign peer policy used by this deployment.
    #[arg(long, value_name = "path")]
    pub(crate) policy: PathBuf,
    /// Strict composed repository-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) store: PathBuf,
    /// Durable external plan and recovery journal directory.
    #[arg(long, value_name = "path")]
    pub(crate) journal: PathBuf,
    #[command(subcommand)]
    pub(crate) operation: CampaignStoreGcCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignStoreGcCommand {
    /// Inventory exact roots and persist a non-destructive deletion plan.
    Plan,
    /// Durably cancel a planned journal before deletion begins.
    Cancel,
    /// Revalidate every generation and apply one persisted deletion plan.
    Apply,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignStoreTransformArgs {
    #[command(subcommand)]
    pub(crate) transform: CampaignStoreTransformCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignStoreTransformCommand {
    /// Repack one exact packed-leaf generation.
    Packed(CampaignStorePackedTransformArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignStorePackedTransformArgs {
    /// Strict composed repository-store deployment file.
    #[arg(long, value_name = "path")]
    pub(crate) store: PathBuf,
    /// Durable external plan and recovery journal directory.
    #[arg(long, value_name = "path")]
    pub(crate) journal: PathBuf,
    /// Exact packed graph node; optional only when exactly one exists.
    #[arg(long, value_name = "node")]
    pub(crate) node: Option<String>,
    #[command(subcommand)]
    pub(crate) operation: CampaignStorePackedTransformCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignStorePackedTransformCommand {
    /// Persist a non-destructive exact-generation repack plan.
    Plan,
    /// Revalidate and apply one persisted exact-generation repack plan.
    Apply,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignListArgs {
    /// Exclusive campaign-name cursor returned by the preceding page.
    #[arg(long, value_name = "NAME")]
    pub(crate) after: Option<String>,
    /// Maximum campaign heads returned in each page.
    #[arg(long, value_name = "COUNT", default_value_t = 32)]
    pub(crate) limit: u32,
    /// Maximum authenticated pages followed from the supplied cursor.
    #[arg(long, value_name = "COUNT", default_value_t = 1)]
    pub(crate) pages: u32,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignAttachArgs {
    /// Canonical campaign name.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Absolute pathname of the authenticated local executor socket.
    #[arg(long, value_name = "PATH", required = true)]
    pub(crate) executor_socket: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignFixtureArgs {
    #[command(subcommand)]
    pub(crate) fixture: CampaignFixtureCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignFixtureCommand {
    /// Generate the adaptive network-recovery reference campaign.
    WorkedNetwork(CampaignWorkedNetworkFixtureArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignWorkedNetworkFixtureArgs {
    /// New directory that will receive the complete fixture.
    #[arg(long, value_name = "DIR", required = true)]
    pub(crate) output: PathBuf,
    /// AOS-built Linux kernel for the executable Envoy network fixture.
    #[arg(long, value_name = "FILE", requires_all = ["root_image", "qemu", "plugin"])]
    pub(crate) kernel: Option<PathBuf>,
    /// Immutable root.ext4 from the AOS Envoy network guest package.
    #[arg(long, value_name = "FILE", requires_all = ["kernel", "qemu", "plugin"])]
    pub(crate) root_image: Option<PathBuf>,
    /// Packaged Crucible QEMU executable for the executable fixture.
    #[arg(long, value_name = "FILE", requires_all = ["kernel", "root_image", "plugin"])]
    pub(crate) qemu: Option<PathBuf>,
    /// Matching packaged Crucible QEMU plugin for the executable fixture.
    #[arg(long, value_name = "FILE", requires_all = ["kernel", "root_image", "qemu"])]
    pub(crate) plugin: Option<PathBuf>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignValidateImportArgs {
    /// Strict import manifest to validate; repeated manifests share one bound.
    #[arg(value_name = "MANIFEST", required = true)]
    pub(crate) manifests: Vec<PathBuf>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignValidateArgs {
    /// Canonical campaign name to authenticate through the connected service.
    #[arg(
        value_name = "NAME",
        required_unless_present = "policy",
        conflicts_with = "policy"
    )]
    pub(crate) name: Option<String>,
    /// Canonical binary CampaignPolicy record to validate offline.
    #[arg(long, value_name = "FILE", required_unless_present = "name")]
    pub(crate) policy: Option<PathBuf>,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignScenarioArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignScenarioCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignScenarioCommand {
    /// Compile canonical scenario TOML and an empty genesis schedule.
    Compile(CampaignScenarioCompileArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignScenarioCompileArgs {
    /// Canonical Crucible scenario TOML using the current scenario schema.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
    /// New directory that will receive scenario.bin, schedule.bin, and import.toml.
    #[arg(long, value_name = "DIR", required = true)]
    pub(crate) output: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignConfigurationArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignConfigurationCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignConfigurationCommand {
    /// Compile a canonical current-schema schedule against one scenario.
    Compile(CampaignConfigurationCompileArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignConfigurationCompileArgs {
    /// Canonical Crucible scenario TOML using the current scenario schema.
    #[arg(value_name = "SCENARIO")]
    pub(crate) scenario: PathBuf,
    /// Nonempty canonical Crucible Schedule V5 compact binary.
    #[arg(value_name = "SCHEDULE")]
    pub(crate) schedule: PathBuf,
    /// New directory that will receive scenario.bin, schedule.bin, and import.toml.
    #[arg(long, value_name = "DIR", required = true)]
    pub(crate) output: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignScheduleArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignScheduleCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignScheduleCommand {
    /// Compile a strict TOML decision list into canonical Schedule V5 bytes.
    Compile(CampaignScheduleCompileArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignScheduleCompileArgs {
    /// Strict version-one campaign decision TOML.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
    /// New file that will receive the canonical Schedule V5 body.
    #[arg(long, value_name = "OUTPUT", required = true)]
    pub(crate) output: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignPolicyArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignPolicyCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignPolicyCommand {
    /// Compile a strict TOML policy into its canonical binary record.
    Compile(CampaignPolicyCompileArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignPolicyCompileArgs {
    /// Strict current version-three campaign policy TOML.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
    /// Canonical scenario TOML used to resolve selectable IDs and tag predicates.
    #[arg(long, value_name = "SCENARIO")]
    pub(crate) scenario: Option<PathBuf>,
    /// New file that will receive the canonical binary policy record.
    #[arg(long, value_name = "OUTPUT", required = true)]
    pub(crate) output: PathBuf,
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignLineageArgs {
    #[command(subcommand)]
    pub(crate) command: CampaignLineageCommand,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub(crate) enum CampaignLineageCommand {
    /// Compile a strict TOML lineage into its canonical binary record.
    Compile(CampaignLineageCompileArgs),
}

#[derive(Args, Debug, PartialEq, Eq)]
pub(crate) struct CampaignLineageCompileArgs {
    /// Strict version-one campaign lineage TOML.
    #[arg(value_name = "INPUT")]
    pub(crate) input: PathBuf,
    /// New file that will receive the canonical binary lineage record.
    #[arg(long, value_name = "OUTPUT", required = true)]
    pub(crate) output: PathBuf,
}
