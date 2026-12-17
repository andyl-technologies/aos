//! CLI parsing, planning, backend selection, and run workflow tests.

use super::*;

#[test]
fn campaign_debug_route_exposes_explicit_writable_branch_opt_in() {
    let cli = Cli::parse_from([
        "crucible",
        "--daemon",
        "https://127.0.0.1:9443",
        "campaign",
        "--socket",
        "/run/crucible/campaign.sock",
        "--principal",
        "debugger",
        "debug",
        "midpoint",
        "--snapshot",
        "snapshot-id",
        "--finding",
        "finding-id",
        "--node",
        "vm-a",
    ]);
    let Commands::Campaign(campaign) = cli.command else {
        panic!("campaign debug must remain a public campaign command");
    };
    let CampaignCommand::Debug(debug) = campaign.command else {
        panic!("campaign debug must parse to its owner-backed route");
    };

    assert_eq!(debug.name, "midpoint");
    assert_eq!(debug.node, "vm-a");
    assert_eq!(debug.gdb_listen, "127.0.0.1:0");
    assert!(!debug.writable);

    let writable = Cli::parse_from([
        "crucible",
        "--daemon",
        "https://127.0.0.1:9443",
        "campaign",
        "--socket",
        "/run/crucible/campaign.sock",
        "--principal",
        "debugger",
        "debug",
        "midpoint",
        "--snapshot",
        "snapshot-id",
        "--finding",
        "finding-id",
        "--node",
        "vm-a",
        "--writable",
    ]);
    let Commands::Campaign(campaign) = writable.command else {
        panic!("writable campaign debug must remain a campaign command");
    };
    let CampaignCommand::Debug(debug) = campaign.command else {
        panic!("writable campaign debug must use the owner-backed route");
    };
    assert!(debug.writable);
}

use clap::CommandFactory;

pub(super) const TEST_SCENARIO: &str = "builtin:happy-path.scn";

#[derive(Default)]
pub(super) struct RecordingBackendRouteRecorder {
    pub(super) remote_daemons: Vec<String>,
    pub(super) local_backends: Vec<ResolvedLocalBackend>,
    pub(super) announcements: Vec<String>,
}

impl BackendRouteRecorder for RecordingBackendRouteRecorder {
    fn record_remote_daemon(&mut self, daemon: &str) {
        self.remote_daemons.push(daemon.to_string());
    }

    fn record_local_backend(&mut self, backend: &ResolvedLocalBackend) {
        self.local_backends.push(backend.clone());
    }

    fn record_backend_announcement(&mut self, message: &str) {
        self.announcements.push(message.to_string());
    }
}

#[derive(Default)]
pub(super) struct RecordingBackendCommandRunner {
    pub(super) local_runs: Vec<ResolvedLocalBackend>,
    pub(super) remote_runs: Vec<String>,
    pub(super) outcomes: Vec<BackendCommandOutcome>,
    pub(super) evidence_override: Option<BackendExecutionEvidence>,
}

impl BackendCommandRunner for RecordingBackendCommandRunner {
    fn run_local(
        &mut self,
        backend: &ResolvedLocalBackend,
        thin_plan: &CliThinWrapperPlan,
        backend_plan: &BackendSelectionPlan,
        ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
        _run_plan: Option<&RunInvocationPlan>,
        _verify_plan: Option<&VerifyInvocationPlan>,
        _save_plan: Option<&SaveInvocationPlan>,
    ) -> Result<BackendCommandExecution, CliError> {
        self.local_runs.push(backend.clone());
        let outcome = backend_command_outcome(thin_plan, backend_plan, ergonomics_plan);
        self.outcomes.push(outcome.clone());
        Ok(BackendCommandExecution {
            outcome,
            evidence: self
                .evidence_override
                .clone()
                .or_else(|| backend_plan.expected_execution_evidence())
                .ok_or_else(|| backend_error("test local route has no execution identity"))?,
        })
    }

    fn run_remote(
        &mut self,
        daemon: &str,
        thin_plan: &CliThinWrapperPlan,
        backend_plan: &BackendSelectionPlan,
        ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
        _run_plan: Option<&RunInvocationPlan>,
        _verify_plan: Option<&VerifyInvocationPlan>,
        _save_plan: Option<&SaveInvocationPlan>,
    ) -> Result<BackendCommandExecution, CliError> {
        self.remote_runs.push(daemon.to_string());
        let outcome = backend_command_outcome(thin_plan, backend_plan, ergonomics_plan);
        self.outcomes.push(outcome.clone());
        Ok(BackendCommandExecution {
            outcome,
            evidence: self.evidence_override.clone().unwrap_or_else(|| {
                BackendExecutionEvidence::RemoteDaemon {
                    daemon: daemon.to_string(),
                }
            }),
        })
    }
}

#[derive(Default)]
pub(super) struct RecordingDeterminismErgonomicsRecorder {
    pub(super) seeds: Vec<ResolvedSeed>,
    pub(super) formats: Vec<OutputFormat>,
    pub(super) failure_rules: Vec<FailureArtifactRule>,
}

impl DeterminismErgonomicsRecorder for RecordingDeterminismErgonomicsRecorder {
    fn record_seed_resolution(&mut self, seed: &ResolvedSeed) {
        self.seeds.push(seed.clone());
    }

    fn record_trace_format(&mut self, format: OutputFormat) {
        self.formats.push(format);
    }

    fn record_failure_artifact_rule(&mut self, rule: &FailureArtifactRule) {
        self.failure_rules.push(rule.clone());
    }
}

pub(super) fn write_valid_run_scenario(temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
    let form = valid_run_scenario_form()?;
    let path = temp.path().join("scenario.toml");
    fs::write(&path, form.to_canonical_toml()?)?;
    Ok(path)
}

pub(super) fn valid_run_scenario_form() -> Result<crucible_engine::ScenarioDefForm, Box<dyn Error>>
{
    let fixture = crucible_engine::happy_path_scenario()?;
    Ok(crucible_engine::ScenarioDefForm::from_components(
        fixture.scenario.world(),
        &crucible_engine::Plan::empty(),
        &crucible_engine::Properties::empty(),
        fixture.scenario.seed(),
    )?)
}

/// Parameterized fixture builder for search scenario TOML and retained-evidence
/// inputs used across CLI surface and replay-artifact tests.
#[derive(Clone, Copy)]
pub(super) enum SearchScenarioFixture {
    Frontier,
    NamedTruth,
    RetainedEvidence,
    TerminalQuiescence,
    TerminalSometimes,
}

impl SearchScenarioFixture {
    fn filename(self) -> &'static str {
        match self {
            Self::Frontier => "search-frontier-scenario.toml",
            Self::NamedTruth => "search-named-truth-scenario.toml",
            Self::RetainedEvidence => "search-retained-evidence-scenario.toml",
            Self::TerminalQuiescence => "search-terminal-quiescence-scenario.toml",
            Self::TerminalSometimes => "search-terminal-sometimes-scenario.toml",
        }
    }

    pub(super) fn form(self) -> Result<crucible_engine::ScenarioDefForm, Box<dyn Error>> {
        let (world, assertion, seed) = match self {
            Self::Frontier => (
                search_frontier_world()?,
                None,
                crucible_engine::Seed::default(),
            ),
            Self::NamedTruth => (
                search_frontier_world()?,
                Some((
                    "cli-search-named-truth",
                    "CLI search named truth must hold",
                    crucible_engine::Property::Always {
                        predicate: crucible_engine::Predicate::named("cli-search/named-truth"),
                    },
                )),
                crucible_engine::Seed::from_u64(0x5151),
            ),
            Self::RetainedEvidence => (
                search_retained_evidence_world()?,
                Some((
                    "cli-search-retained-evidence",
                    "CLI search retained evidence marker must not appear",
                    crucible_engine::Property::Always {
                        predicate: crucible_engine::Predicate::not(
                            crucible_engine::Predicate::guest_marker(
                                crucible_engine::MarkerId::from_name("forbidden-search-marker"),
                            ),
                        ),
                    },
                )),
                crucible_engine::Seed::from_u64(0x5252),
            ),
            Self::TerminalQuiescence => (
                search_retained_evidence_world()?,
                Some((
                    "cli-search-retained-terminal-quiescence",
                    "CLI search terminal quiescence must not be retained",
                    crucible_engine::Property::AfterQuiescence {
                        predicate: crucible_engine::Predicate::not(
                            crucible_engine::Predicate::quiescent(),
                        ),
                    },
                )),
                crucible_engine::Seed::from_u64(0x5353),
            ),
            Self::TerminalSometimes => (
                search_retained_evidence_world()?,
                Some((
                    "cli-search-retained-terminal-sometimes",
                    "CLI search terminal retained marker must eventually appear",
                    crucible_engine::Property::Sometimes {
                        predicate: crucible_engine::Predicate::guest_marker(
                            crucible_engine::MarkerId::from_name("never-terminal-sometimes-marker"),
                        ),
                    },
                )),
                crucible_engine::Seed::from_u64(0x5454),
            ),
        };
        let properties = match assertion {
            Some((id, message, property)) => {
                crucible_engine::Properties::from_assertions_for_world(
                    &world,
                    vec![crucible_engine::AssertionDef {
                        id: crucible_engine::AssertionId::from_name(id),
                        message: String::from(message),
                        property,
                    }],
                )?
            }
            None => crucible_engine::Properties::empty(),
        };
        Ok(crucible_engine::ScenarioDefForm::from_components(
            &world,
            &crucible_engine::Plan::empty(),
            &properties,
            seed,
        )?)
    }

    pub(super) fn write_scenario(self, temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
        write_temp_toml(temp, self.filename(), &self.form()?.to_canonical_toml()?)
    }

    pub(super) fn retained_evidence_toml(self, configuration: &str) -> String {
        let body = match self {
            Self::RetainedEvidence => format!(
                "[[evidence]]\nconfiguration = \"{configuration}\"\nkind = \"guest-marker\"\nnode = \"cli-search-retained-node\"\nmarker = \"forbidden-search-marker\"\nretired_icount = 7\n"
            ),
            Self::TerminalQuiescence => format!(
                "[[evidence]]\nconfiguration = \"{configuration}\"\nkind = \"terminal-quiescence\"\nquiescent = true\n"
            ),
            Self::TerminalSometimes => format!(
                "[[evidence]]\nconfiguration = \"{configuration}\"\nkind = \"evaluation-boundary\"\nvirtual_time_ticks = 50\n\n[[evidence]]\nconfiguration = \"{configuration}\"\nkind = \"terminal-quiescence\"\nquiescent = true\n"
            ),
            Self::Frontier | Self::NamedTruth => String::new(),
        };
        format!("schema = \"crucible.search-retained-evidence.v1\"\n\n{body}")
    }
}

fn write_temp_toml(temp: &TempDir, name: &str, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    let path = temp.path().join(name);
    fs::write(&path, body)?;
    Ok(path)
}

fn single_node_search_world(
    name: &str,
    cmdline: &str,
    white_box: crucible_engine::WhiteBoxPolicy,
) -> Result<crucible_engine::World, Box<dyn Error>> {
    Ok(crucible_engine::World::from_nodes(vec![
        crucible_engine::WorldNode {
            id: crucible_engine::NodeId {
                name: String::from(name),
            },
            arch: crucible_engine::NodeTemplate::DEFAULT_ARCH,
            memory_mib: crucible_engine::NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from(cmdline),
            ready_point: crucible_engine::ReadyPoint::FixedIcount {
                icount: crucible_engine::Icount { retired: 100 },
            },
            white_box,
            smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        },
    ])?)
}

pub(super) fn write_search_frontier_scenario(temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
    SearchScenarioFixture::Frontier.write_scenario(temp)
}

pub(super) fn write_search_named_truth_scenario(temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
    SearchScenarioFixture::NamedTruth.write_scenario(temp)
}

pub(super) fn write_search_retained_evidence_scenario(
    temp: &TempDir,
) -> Result<PathBuf, Box<dyn Error>> {
    SearchScenarioFixture::RetainedEvidence.write_scenario(temp)
}

pub(super) fn write_search_terminal_quiescence_scenario(
    temp: &TempDir,
) -> Result<PathBuf, Box<dyn Error>> {
    SearchScenarioFixture::TerminalQuiescence.write_scenario(temp)
}

pub(super) fn write_search_terminal_sometimes_scenario(
    temp: &TempDir,
) -> Result<PathBuf, Box<dyn Error>> {
    SearchScenarioFixture::TerminalSometimes.write_scenario(temp)
}

pub(super) fn write_search_schedule_named_truths(
    temp: &TempDir,
    value: bool,
) -> Result<PathBuf, Box<dyn Error>> {
    let filename = if value {
        "search-named-truths-true.toml"
    } else {
        "search-named-truths-false.toml"
    };
    write_temp_toml(
        temp,
        filename,
        &valid_search_schedule_named_truths_toml(value),
    )
}

pub(super) fn valid_search_schedule_named_truths_toml(value: bool) -> String {
    format!(
        "schema = \"crucible.search-schedule-named-truths.v1\"\n\n[[truth]]\nname = \"cli-search/named-truth\"\nvalue = {value}\n"
    )
}

pub(super) fn write_search_retained_evidence(temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
    write_temp_toml(
        temp,
        "search-retained-evidence.toml",
        &valid_search_retained_evidence_toml("root"),
    )
}

pub(super) fn write_search_terminal_quiescence_retained_evidence(
    temp: &TempDir,
) -> Result<PathBuf, Box<dyn Error>> {
    write_temp_toml(
        temp,
        "search-terminal-quiescence-retained-evidence.toml",
        &valid_search_terminal_quiescence_retained_evidence_toml("root"),
    )
}

pub(super) fn write_search_terminal_sometimes_retained_evidence(
    temp: &TempDir,
) -> Result<PathBuf, Box<dyn Error>> {
    write_temp_toml(
        temp,
        "search-terminal-sometimes-retained-evidence.toml",
        &valid_search_terminal_sometimes_retained_evidence_toml("root"),
    )
}

pub(super) fn valid_search_retained_evidence_toml(configuration: &str) -> String {
    SearchScenarioFixture::RetainedEvidence.retained_evidence_toml(configuration)
}

pub(super) fn valid_search_terminal_quiescence_retained_evidence_toml(
    configuration: &str,
) -> String {
    SearchScenarioFixture::TerminalQuiescence.retained_evidence_toml(configuration)
}

pub(super) fn valid_search_terminal_sometimes_retained_evidence_toml(
    configuration: &str,
) -> String {
    SearchScenarioFixture::TerminalSometimes.retained_evidence_toml(configuration)
}

pub(super) fn valid_fuzz_family_toml() -> &'static str {
    r#"schema = "crucible.scenario-family.v3"
topology_shapes = ["ring"]
fault_densities = [0]

[seed_space]
kind = "generated"
meta_seed = "0x55"
count = 2

[topology_size]
min = 1
max = 2

[node_template]
fixed_icount = 17
cmdline = "cli-fuzz-family"
"#
}

#[test]
fn fuzz_family_authoring_uses_current_density_and_fault_plan_schema() {
    let authored = valid_fuzz_family_toml();
    let decoded = load_fuzz_family_toml("current fixture", authored)
        .unwrap_or_else(|error| panic!("current family should decode: {error}"));
    assert_eq!(decoded.space().fault_densities(), &[0]);

    let old = authored.replace("crucible.scenario-family.v3", "crucible.scenario-family.v2");
    let error = load_fuzz_family_toml("old fixture", &old)
        .err()
        .unwrap_or_else(|| panic!("old family schema must be rejected"));
    assert!(error.to_string().contains("unsupported schema"));

    let missing_plan = authored.replace("fault_densities = [0]", "fault_densities = [1]");
    let error = load_fuzz_family_toml("missing plan", &missing_plan)
        .err()
        .unwrap_or_else(|| panic!("positive density needs a fault plan"));
    assert!(error.to_string().contains("requires fault_plan_toml"));

    let empty_plan = crucible_engine::Plan::empty()
        .to_canonical_toml()
        .unwrap_or_else(|error| panic!("empty plan should serialize: {error}"));
    let with_plan = authored.replace(
        "fault_densities = [0]",
        &format!("fault_densities = [0]\nfault_plan_toml = '''\n{empty_plan}\n'''"),
    );
    load_fuzz_family_toml("canonical empty plan", &with_plan)
        .unwrap_or_else(|error| panic!("canonical fault plan should decode: {error}"));
}

#[test]
fn live_qemu_fuzz_fixture_pins_a_searchable_fault_plan() {
    let authored =
        include_str!("../../../../../tests/crucible/fixtures/live-qemu-fuzz.family.toml");
    let family = load_fuzz_family_toml("live QEMU fuzz fixture", authored)
        .unwrap_or_else(|error| panic!("live QEMU fuzz family should decode: {error}"));
    let pinned = family
        .instantiate_sample(0)
        .unwrap_or_else(|error| panic!("live QEMU fuzz family should pin: {error}"));
    let bindings = pinned.form().plan().fault_signals().bindings();

    assert_eq!(family.space().fault_densities(), &[1]);
    assert_eq!(bindings.len(), 1);
    let ::crucible_engine::model::BindingSearchPolicy::BranchParameter { candidates, .. } =
        bindings[0].search()
    else {
        panic!("live QEMU fuzz binding must expose typed parameter candidates");
    };
    assert_eq!(candidates.len(), 2);
}

pub(super) fn write_valid_fuzz_family(temp: &TempDir) -> Result<PathBuf, Box<dyn Error>> {
    let path = temp.path().join("family.toml");
    fs::write(&path, valid_fuzz_family_toml())?;
    Ok(path)
}

pub(super) fn search_frontier_world() -> Result<crucible_engine::World, Box<dyn Error>> {
    single_node_search_world(
        "cli-search-node",
        "crucible-cli-search-frontier",
        crucible_engine::WhiteBoxPolicy::Disabled,
    )
}

pub(super) fn search_retained_evidence_world() -> Result<crucible_engine::World, Box<dyn Error>> {
    single_node_search_world(
        "cli-search-retained-node",
        "crucible-cli-search-retained",
        crucible_engine::WhiteBoxPolicy::Enabled,
    )
}

pub(super) fn search_frontier_decisions() -> Vec<crucible_engine::Decision> {
    [
        "cli-search/packet-loss",
        "cli-search/decision-rng",
        "cli-search/scheduler-point",
    ]
    .into_iter()
    .map(|label| {
        ::crucible_engine::test_support::typed_search_decision_for_test(label)
            .unwrap_or_else(|error| panic!("typed search fixture should build: {error}"))
    })
    .collect()
}

pub(super) fn property_selector_scenario_form()
-> Result<crucible_engine::ScenarioDefForm, Box<dyn Error>> {
    let fixture = crucible_engine::happy_path_scenario()?;
    let properties = crucible_engine::Properties::from_assertions_for_world(
        fixture.scenario.world(),
        vec![
            property_selector_assertion(SAVE_DOUBLE_ASSERTION_VIOLATION),
            property_selector_assertion("split-active"),
        ],
    )?;
    Ok(crucible_engine::ScenarioDefForm::from_components(
        fixture.scenario.world(),
        &crucible_engine::Plan::empty(),
        &properties,
        fixture.scenario.seed(),
    )?)
}

pub(super) fn property_selector_assertion(name: &str) -> crucible_engine::AssertionDef {
    crucible_engine::AssertionDef {
        id: crucible_engine::AssertionId::from_name(name),
        message: format!("{name} test selector"),
        property: crucible_engine::Property::Always {
            predicate: crucible_engine::Predicate::at(crucible_engine::VirtualTime { ticks: 999 }),
        },
    }
}

pub(super) fn spawn_production_lifecycle_server() -> Result<String, Box<dyn Error>> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(_) => return,
        };
        runtime.block_on(async move {
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(_) => return,
            };
            let control_plane = LifecycleControlPlane::new(
                "crucible-cli-test-daemon",
                Vec::new(),
                |_scenario: &crucible_engine::ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
            )
            .with_terminal_session_retention(true);
            let _server =
                crucible_control_server::serve_lifecycle_http2(listener, control_plane).await;
        });
    });
    Ok(address.to_string())
}

#[derive(Default)]
pub(super) struct FakeSeedEnvironment {
    pub(super) seed: Option<String>,
}

impl SeedEnvironment for FakeSeedEnvironment {
    fn variable(&self, name: &'static str) -> Option<String> {
        if name == CRUCIBLE_SEED_ENV {
            self.seed.clone()
        } else {
            None
        }
    }
}

pub(super) struct FakeSeedEntropySource {
    pub(super) next: u64,
    pub(super) draws: usize,
}

impl FakeSeedEntropySource {
    pub(super) fn new(next: u64) -> Self {
        Self { next, draws: 0 }
    }
}

impl SeedEntropySource for FakeSeedEntropySource {
    fn generated_seed(&mut self) -> Result<u64, CliError> {
        self.draws += 1;
        Ok(self.next)
    }
}

#[derive(Default)]
pub(super) struct FakeQemuDiscoveryEnvironment {
    qemu: Option<String>,
    plugin: Option<String>,
}

impl QemuDiscoveryEnvironment for FakeQemuDiscoveryEnvironment {
    fn variable(&self, name: &'static str) -> Option<String> {
        match name {
            CRUCIBLE_QEMU_ENV => self.qemu.clone(),
            CRUCIBLE_PLUGIN_ENV => self.plugin.clone(),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct FakeAosQemuPackageSet {
    qemu: Option<PathBuf>,
    plugin: Option<PathBuf>,
}

impl AosQemuPackageSet for FakeAosQemuPackageSet {
    fn qemu_path(&self) -> Option<PathBuf> {
        self.qemu.clone()
    }

    fn plugin_path(&self) -> Option<PathBuf> {
        self.plugin.clone()
    }
}

pub(super) fn canonical_trace_entries() -> Vec<CanonicalLogEntry> {
    vec![
        CanonicalLogEntry {
            sequence: 0,
            virtual_time_ticks: 10,
            node: String::from("node-a"),
            kind: String::from("decision"),
            summary: String::from("deliver packet"),
        },
        CanonicalLogEntry {
            sequence: 1,
            virtual_time_ticks: 12,
            node: String::from("node-b"),
            kind: String::from("assertion"),
            summary: String::from("property ok"),
        },
    ]
}

pub(super) fn verify_compare_artifacts_with_paths(
    left: &Path,
    right_bytes: &[u8],
    _cli: &Cli,
) -> Result<CliError, Box<dyn Error>> {
    let temp = TempDir::new()?;
    let right = temp.path().join("right.crucible");
    fs::write(&right, right_bytes)?;
    let compare_cli = Cli::parse_from([
        String::from("crucible"),
        String::from("--backend"),
        String::from("double"),
        String::from("verify"),
        String::from("--compare"),
        left.display().to_string(),
        right.display().to_string(),
    ]);
    let Commands::Verify(args) = &compare_cli.command else {
        panic!("expected verify command");
    };
    let verify_plan = plan_verify_invocation(args, temp.path())?;
    let error = execute_backend_routed_command(
        &plan_cli_invocation(&compare_cli),
        &plan_backend_selection(&compare_cli)?.expect("verify should require backend selection"),
        None,
        None,
        Some(&verify_plan),
        None,
        &mut LocalBackendCommandRunner,
    )
    .expect_err("mismatched compare artifacts should fail");
    Ok(error)
}

pub(super) fn temp_qemu_artifacts(temp: &TempDir) -> Result<(String, String), Box<dyn Error>> {
    qemu_artifacts_in_dir(
        temp.path(),
        "test-qemu-build-v1",
        &required_qemu_plugin_abi(),
    )
}

pub(super) fn qemu_artifacts_in_dir(
    dir: &Path,
    qemu_build_id: &str,
    plugin_abi: &str,
) -> Result<(String, String), Box<dyn Error>> {
    fs::create_dir_all(dir)?;
    let qemu = dir.join("qemu-system-x86_64");
    let plugin = dir.join("crucible-qemu-plugin.so");
    fs::copy(std::env::current_exe()?, &qemu)?;
    let mut perms = fs::metadata(&qemu)?.permissions();
    perms.set_readonly(false);
    fs::set_permissions(&qemu, perms)?;
    fs::write(&plugin, qemu_plugin_elf_fixture())?;
    write_qemu_artifact_markers(dir, qemu_build_id, plugin_abi)?;
    Ok((
        qemu.to_string_lossy().into_owned(),
        plugin.to_string_lossy().into_owned(),
    ))
}

fn qemu_plugin_elf_fixture() -> Vec<u8> {
    qemu_plugin_elf_fixture_with_symbol_section(1)
}

fn qemu_plugin_elf_fixture_with_symbol_section(symbol_section: u16) -> Vec<u8> {
    let strings = b"\0qemu_plugin_install\0qemu_plugin_version\0";
    let string_offset = 64_usize;
    let symbol_offset = (string_offset + strings.len() + 7) & !7;
    let section_offset = symbol_offset + 3 * 24;
    let mut bytes = vec![0_u8; section_offset + 3 * 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2;
    bytes[5] = 1;
    bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
    bytes[40..48].copy_from_slice(&(section_offset as u64).to_le_bytes());
    bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
    bytes[60..62].copy_from_slice(&3_u16.to_le_bytes());
    bytes[string_offset..string_offset + strings.len()].copy_from_slice(strings);

    let install = symbol_offset + 24;
    bytes[install..install + 4].copy_from_slice(&1_u32.to_le_bytes());
    bytes[install + 4] = 0x12;
    bytes[install + 6..install + 8].copy_from_slice(&symbol_section.to_le_bytes());
    let version = symbol_offset + 48;
    let version_name = 1 + b"qemu_plugin_install".len() + 1;
    bytes[version..version + 4].copy_from_slice(&(version_name as u32).to_le_bytes());
    bytes[version + 4] = 0x11;
    bytes[version + 6..version + 8].copy_from_slice(&symbol_section.to_le_bytes());

    let dynstr = section_offset + 64;
    bytes[dynstr + 4..dynstr + 8].copy_from_slice(&3_u32.to_le_bytes());
    bytes[dynstr + 24..dynstr + 32].copy_from_slice(&(string_offset as u64).to_le_bytes());
    bytes[dynstr + 32..dynstr + 40].copy_from_slice(&(strings.len() as u64).to_le_bytes());
    let dynsym = section_offset + 128;
    bytes[dynsym + 4..dynsym + 8].copy_from_slice(&11_u32.to_le_bytes());
    bytes[dynsym + 24..dynsym + 32].copy_from_slice(&(symbol_offset as u64).to_le_bytes());
    bytes[dynsym + 32..dynsym + 40].copy_from_slice(&(72_u64).to_le_bytes());
    bytes[dynsym + 40..dynsym + 44].copy_from_slice(&1_u32.to_le_bytes());
    bytes[dynsym + 56..dynsym + 64].copy_from_slice(&(24_u64).to_le_bytes());
    bytes
}

#[test]
fn cli_hermetic_qemu_discovery_rejects_text_artifact_impersonation() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new()?;
    let (qemu, plugin) = temp_qemu_artifacts(&temp)?;
    fs::write(&qemu, b"#!/bin/false\n")?;
    let error = validate_qemu_artifacts(Path::new(&qemu), Path::new(&plugin))
        .expect_err("a text file must not impersonate the patched executable");
    assert!(error.to_string().contains("ELF artifact"));

    fs::copy(std::env::current_exe()?, &qemu)?;
    fs::write(&plugin, b"qemu_plugin_install\0qemu_plugin_version\0")?;
    let error = validate_qemu_artifacts(Path::new(&qemu), Path::new(&plugin))
        .expect_err("symbol-shaped text must not impersonate the plugin");
    assert!(error.to_string().contains("ELF artifact"));

    let mut names_only = vec![0_u8; 64];
    names_only[..4].copy_from_slice(b"\x7fELF");
    names_only[4] = 2;
    names_only[5] = 1;
    names_only[16..18].copy_from_slice(&3_u16.to_le_bytes());
    names_only.extend_from_slice(b"qemu_plugin_install\0qemu_plugin_version\0");
    fs::write(&plugin, names_only)?;
    let error = probe_qemu_plugin(Path::new(&plugin))
        .expect_err("names outside .dynsym must not impersonate exported symbols");
    assert!(error.to_string().contains("dynamic symbol table"));

    fs::write(&plugin, qemu_plugin_elf_fixture_with_symbol_section(0))?;
    let error = probe_qemu_plugin(Path::new(&plugin))
        .expect_err("undefined dynamic symbols must not satisfy plugin discovery");
    assert!(error.to_string().contains("qemu_plugin_install"));
    Ok(())
}

pub(super) fn write_qemu_artifact_markers(
    dir: &Path,
    qemu_build_id: &str,
    plugin_abi: &str,
) -> Result<(), Box<dyn Error>> {
    let shmem_abi_version = crucible_engine::SHMEM_ABI_VERSION;
    fs::write(
        dir.join("qemu-build-identity.env"),
        format!(
            "qemu_plugins_enabled=true\nqemu_crucible_atomic_patch_applied=true\nqemu_sim_capability=qemu-crucible\nqemu_atomic_patch_hash=sha256-test-qemu-atomic-patch\nqemu_shmem_abi_version={shmem_abi_version}\nqemu_shmem_abi={plugin_abi}\nqemu_shmem_header=include/aos/crucible/crucible_shmem_abi.h\nqemu_shmem_header_hash=sha256-test-shmem-header\nqemu_build_id={qemu_build_id}\n"
        ),
    )?;
    fs::write(
        dir.join("crucible-qemu-plugin-build-info"),
        format!(
            "package=crucible-qemu-plugin\nqemu_package=qemu-crucible\nqemu_build_id={qemu_build_id}\nshmem_abi_version={shmem_abi_version}\nshmem_abi={plugin_abi}\nshmem_generated_header=include/aos/crucible/crucible_shmem_abi.h\nshmem_generated_header_hash=sha256-test-shmem-header\nplugin_abi={plugin_abi}\n"
        ),
    )?;
    Ok(())
}

pub(super) fn write_savepoint_handle_fixture(
    dir: &Path,
    label: &str,
    form: &crucible_engine::ScenarioDefForm,
    schedule: &Schedule,
    checkpoint: crucible_engine::ContentHash,
    frontier_ticks: u64,
    canonical_log: &str,
) -> Result<PathBuf, Box<dyn Error>> {
    fs::create_dir_all(dir)?;
    let scenario = form.scenario_def();
    let scenario_payload = form.to_compact_binary();
    let schedule_payload = schedule.to_compact_binary();
    let mut text = String::new();
    artifact_line(
        &mut text,
        &["schema", REPLAY_CLOSURE_SAVEPOINT_HANDLE_SCHEMA],
    );
    artifact_line(&mut text, &["label", label]);
    artifact_line(
        &mut text,
        &["checkpoint", &format_content_hash_ref(checkpoint)],
    );
    artifact_line(
        &mut text,
        &["scenario", &scenario.id().to_hex(), "resume-scenario.toml"],
    );
    artifact_line(
        &mut text,
        &[
            "scenario-payload",
            &content_address_bytes(&scenario_payload),
            &hex_bytes(&scenario_payload),
        ],
    );
    artifact_line(
        &mut text,
        &[
            "schedule-payload",
            &content_address_bytes(&schedule_payload),
            &hex_bytes(&schedule_payload),
        ],
    );
    let replay_closure = b"CCRC\0\0\0\x01\0\0\0\0";
    artifact_line(
        &mut text,
        &[
            "campaign-replay-closure",
            &content_address_bytes(replay_closure),
            &hex_bytes(replay_closure),
        ],
    );
    artifact_line(&mut text, &["frontier", &frontier_ticks.to_string()]);
    artifact_line(&mut text, &["at", "quiescence"]);
    artifact_line(&mut text, &["selector", "none"]);
    artifact_line(
        &mut text,
        &[
            "boundary-proof",
            "breakpoint",
            "1",
            "suspend",
            &frontier_ticks.to_string(),
            &schedule.len().to_string(),
        ],
    );
    let boundary_predicate = crucible_engine::Predicate::quiescent().to_compact_binary();
    artifact_line(
        &mut text,
        &[
            "boundary-predicate",
            &content_address_bytes(&boundary_predicate),
            &hex_bytes(&boundary_predicate),
        ],
    );
    artifact_line(&mut text, &["terminal-condition", "quiescence"]);
    artifact_line(&mut text, &["materialization", "create-savepoint", "reply"]);
    artifact_line(&mut text, &["oracle", "fat==thin-passed"]);
    artifact_line(&mut text, &["canonical-log", canonical_log]);
    let path = dir.join("resume-source.crucible-savepoint");
    fs::write(&path, text)?;
    Ok(path)
}

pub(super) fn replay_to_savepoint_schedule(len: usize) -> Schedule {
    Schedule::from_decisions((0..len).map(|index| {
        crucible_engine::Decision::DeliveryOrder(crucible_engine::DeliveryOrderDecision {
            at: VirtualTime {
                ticks: (index as u64).saturating_add(1),
            },
            order: Vec::new(),
        })
    }))
}

pub(super) fn externalized_replay_artifact_text(
    artifact_bytes: &[u8],
    store_root: &Path,
    keep_inline_payloads: bool,
) -> Result<String, Box<dyn Error>> {
    let mut decoded = decode_reproduction_artifact(artifact_bytes)?;
    let store = crucible_engine::LocalDagStore::new(store_root.to_path_buf());
    let mut store_uris = BTreeMap::new();
    for payload in &decoded.payloads {
        let key = store.put(&payload.bytes)?;
        store_uris.insert(payload.digest.clone(), format_content_hash_ref(key));
    }
    if let Some(store_uri) = store_uris.get(&decoded.scenario.digest) {
        decoded.scenario.store_uri = store_uri.clone();
    }
    for component in &mut decoded.components {
        if let Some(store_uri) = store_uris.get(&component.digest) {
            component.store_uri = store_uri.clone();
        }
    }
    if !keep_inline_payloads {
        decoded.payloads.clear();
    }
    Ok(canonical_artifact_text(&decoded))
}

pub(super) fn backend_routed_subcommand_cases() -> Vec<(CliSubcommand, Vec<&'static str>)> {
    vec![
        (CliSubcommand::Run, vec!["run", TEST_SCENARIO]),
        (CliSubcommand::Verify, vec!["verify", TEST_SCENARIO]),
        (
            CliSubcommand::Save,
            vec!["save", TEST_SCENARIO, "--at", "quiescence"],
        ),
        (
            CliSubcommand::Resume,
            vec!["resume", "blake3:test-savepoint"],
        ),
        (CliSubcommand::Replay, vec!["replay", "case.crucible"]),
        (CliSubcommand::Search, vec!["search", TEST_SCENARIO]),
        (
            CliSubcommand::Fuzz,
            vec!["fuzz", crucible_engine::FAULT_CAMPAIGN_FAMILY_NAME],
        ),
        (CliSubcommand::Debug, vec!["debug", "case.crucible"]),
        (
            CliSubcommand::Serve,
            vec!["serve", "--listen", "127.0.0.1:9000"],
        ),
    ]
}

pub(super) fn cli_from_owned(args: Vec<String>) -> Cli {
    Cli::parse_from(args)
}

#[test]
fn cli_output_format_defaults_follow_stdout_destination() {
    assert_eq!(resolve_output_format(None, true), OutputFormat::Table);
    assert_eq!(resolve_output_format(None, false), OutputFormat::Jsonl);
    assert_eq!(
        resolve_output_format(Some(OutputFormat::Json), true),
        OutputFormat::Json
    );
    assert_eq!(
        resolve_output_format(Some(OutputFormat::Table), false),
        OutputFormat::Table
    );

    let cli = Cli::parse_from(["crucible", "run", TEST_SCENARIO]);
    assert_eq!(cli.format, None);
}

#[test]
pub(super) fn cli_skeleton_exposes_closed_subcommand_set() {
    let mut names = Cli::command()
        .get_subcommands()
        .map(|command| command.get_name().to_string())
        .collect::<Vec<_>>();
    names.sort();

    assert_eq!(
        names,
        [
            "campaign",
            "completions",
            "debug",
            "fuzz",
            "replay",
            "resume",
            "run",
            "save",
            "scenario",
            "search",
            "selftest",
            "serve",
            "store",
            "triage",
            "verify",
        ]
    );
}

#[test]
pub(super) fn cli_skeleton_parses_global_flag_block() {
    let cli = Cli::parse_from([
        "crucible",
        "--seed",
        "0x10",
        "--backend",
        "double",
        "--daemon",
        "127.0.0.1:9000",
        "--qemu",
        "/nix/store/qemu/bin/qemu-system-x86_64",
        "--plugin",
        "/nix/store/plugin/lib/crucible-qemu-plugin.so",
        "--store",
        ".crucible-store",
        "--format",
        "json",
        "--trace",
        "trace.jsonl",
        "--artifact-dir",
        "artifacts",
        "--max-artifact-bytes",
        "268435456",
        "-vv",
        "--quiet",
        "run",
        TEST_SCENARIO,
    ]);

    assert_eq!(cli.seed.as_deref(), Some("0x10"));
    assert_eq!(cli.backend, Backend::Double);
    assert_eq!(cli.daemon.as_deref(), Some("127.0.0.1:9000"));
    assert_eq!(
        cli.qemu.as_ref().and_then(|path| path.to_str()),
        Some("/nix/store/qemu/bin/qemu-system-x86_64")
    );
    assert_eq!(
        cli.plugin.as_ref().and_then(|path| path.to_str()),
        Some("/nix/store/plugin/lib/crucible-qemu-plugin.so")
    );
    assert_eq!(
        cli.store.as_ref().and_then(|path| path.to_str()),
        Some(".crucible-store")
    );
    assert_eq!(cli.format, Some(OutputFormat::Json));
    assert_eq!(
        cli.trace.as_ref().and_then(|path| path.to_str()),
        Some("trace.jsonl")
    );
    assert_eq!(cli.artifact_dir.to_str(), Some("artifacts"));
    assert_eq!(cli.max_artifact_bytes, Some(268_435_456));
    assert_eq!(
        cli.artifact_max_bytes().expect("valid artifact limit"),
        268_435_456
    );
    assert_eq!(cli.verbose, 2);
    assert!(cli.quiet);
    assert!(matches!(
        cli.command,
        Commands::Run(RunArgs {
            emit_mock_failure_artifact: false,
            ..
        })
    ));
}

#[test]
pub(super) fn cli_max_artifact_bytes_defaults_to_one_gib_and_rejects_zero() {
    let default_cli = Cli::parse_from(["crucible", "replay", "finding.crucible"]);
    assert_eq!(
        default_cli
            .artifact_max_bytes()
            .expect("default artifact limit"),
        1024 * 1024 * 1024
    );

    let zero_cli = Cli::parse_from([
        "crucible",
        "--max-artifact-bytes",
        "0",
        "replay",
        "finding.crucible",
    ]);
    let error = zero_cli
        .artifact_max_bytes()
        .expect_err("zero --max-artifact-bytes must be rejected");
    assert!(
        error
            .to_string()
            .contains("--max-artifact-bytes must be greater than zero"),
        "unexpected error: {error}"
    );
}

#[test]
pub(super) fn cli_skeleton_rejects_unknown_subcommands() {
    let error = match Cli::try_parse_from(["crucible", "invented"]) {
        Ok(_) => panic!("invented subcommand must be rejected"),
        Err(error) => error,
    };

    assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
}

#[test]
pub(super) fn cli_completions_generates_every_supported_shell_script() -> Result<(), Box<dyn Error>>
{
    let cases = [
        ("bash", Shell::Bash, "complete -F"),
        ("elvish", Shell::Elvish, "set edit:completion:arg-completer"),
        ("fish", Shell::Fish, "complete -c crucible"),
        (
            "powershell",
            Shell::PowerShell,
            "Register-ArgumentCompleter",
        ),
        ("zsh", Shell::Zsh, "#compdef crucible"),
    ];
    let covered_shells = cases.iter().map(|(_, shell, _)| *shell).collect::<Vec<_>>();
    assert_eq!(
        covered_shells,
        Shell::value_variants(),
        "completion tests must cover every shell accepted by Clap"
    );

    for (shell_name, expected_shell, shell_marker) in cases {
        let cli = Cli::parse_from(["crucible", "completions", shell_name]);
        let Commands::Completions(args) = cli.command else {
            panic!("expected completions command for {shell_name}");
        };
        assert_eq!(args.shell, expected_shell);

        let mut script = Vec::new();
        write_completions(args.shell, &mut script);
        let script = String::from_utf8(script)?;

        for needle in ["crucible", "verify", "completions", shell_marker] {
            assert!(
                script.contains(needle),
                "{shell_name} completions are missing `{needle}`:\n{script}"
            );
        }
    }

    Ok(())
}

#[test]
pub(super) fn cli_completions_requires_shell_argument() {
    let error = match Cli::try_parse_from(["crucible", "completions"]) {
        Ok(_) => panic!("completions without shell must be rejected"),
        Err(error) => error,
    };

    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
pub(super) fn cli_completions_ignores_global_daemon_for_thin_wrapper_metadata()
-> Result<(), Box<dyn Error>> {
    let cli = Cli::parse_from([
        "crucible",
        "--daemon",
        "127.0.0.1:9000",
        "completions",
        "bash",
    ]);
    let plan = plan_cli_invocation(&cli);

    assert_eq!(
        plan.delegated_drivers,
        vec![CliDelegatedDriver::ShellCompletionGenerator]
    );
    assert!(plan.state_references.is_empty());
    assert!(plan_backend_selection(&cli)?.is_none());

    Ok(())
}

#[test]
pub(super) fn cli_resume_help_and_version_surface_matches_expected_copy() {
    let mut command = Cli::command();
    let top_help = command.render_long_help().to_string();
    for needle in [
        "Run and inspect Crucible simulations.",
        "run",
        "verify",
        "selftest",
        "save",
        "resume",
        "replay",
        "search",
        "fuzz",
        "serve",
        "completions",
        "--seed <u64|hex>",
        "--backend <auto|qemu|double>",
        "--daemon <addr>",
        "--qemu <path>",
        "--plugin <path>",
        "--store <path>",
        "--format <jsonl|json|table|markdown>",
        "--trace <path>",
        "--artifact-dir <path>",
        "--max-artifact-bytes <bytes>",
        "--quiet",
    ] {
        assert!(
            top_help.contains(needle),
            "top-level help is missing `{needle}`:\n{top_help}"
        );
    }

    let version = Cli::command().render_version().to_string();
    assert_eq!(
        normalize_help_text(&version),
        format!("crucible {}", env!("CARGO_PKG_VERSION")),
        "version output must exactly name the binary and crate version"
    );
    let version_exit = Cli::try_parse_from(["crucible", "--version"])
        .expect_err("--version must render through Clap's display path");
    assert_eq!(cli_parse_error_exit_code(&version_exit), 0);

    for (name, needles) in [
        (
            "run",
            &[
                "SCENARIO",
                "--until <quiescence|virtual-time|property|stopped>",
                "--max-virtual-time <dur>",
                "--max-quanta <n>",
                "--interactive",
                "--save-on <fail|always|never>",
                "--watch",
            ][..],
        ),
        (
            "verify",
            &[
                "SCENARIO",
                "--runs <n>",
                "--adversarial",
                "--bisect",
                "--compare <a> <b>",
            ],
        ),
        (
            "selftest",
            &["--gates <list>", "--with-qemu", "--corpus <path>"],
        ),
        (
            "save",
            &[
                "SCENARIO",
                "--at <virtual-time|quiescence|property|marker>",
                "--label <name>",
                "--max-virtual-time <dur>",
                "--property <assertion>",
                "--marker <name>",
                "--out <path>",
            ],
        ),
        (
            "resume",
            &[
                "SAVEPOINT",
                "--until <quiescence|virtual-time|property|stopped>",
                "--max-virtual-time <dur>",
                "--interactive",
                "--watch",
            ],
        ),
        (
            "replay",
            &[
                "ARTIFACT",
                "--to <savepoint>",
                "--check <original-log>",
                "--bisect <other-artifact>",
            ],
        ),
        (
            "search",
            &[
                "SCENARIO",
                "--strategy <bfs|dfs|guided>",
                "--max-depth <n>",
                "--max-states <n>",
                "--on-violation <stop|collect>",
                "--findings-out <path>",
                "--schedule-named-truths <path>",
                "--retained-evidence <path>",
            ],
        ),
        (
            "fuzz",
            &[
                "FAMILY",
                "--family <path|hash>",
                "--runs <n>",
                "--coverage <basic-block>",
                "--corpus <path>",
                "--on-violation <stop|collect>",
                "--findings-out <path>",
            ],
        ),
        (
            "serve",
            &[
                "--listen <addr>",
                "--store <path>",
                "--max-sessions <n>",
                "--read-only",
            ],
        ),
    ] {
        let help = command
            .find_subcommand_mut(name)
            .unwrap_or_else(|| panic!("{name} subcommand must be registered"))
            .render_long_help()
            .to_string();
        for needle in needles {
            assert!(
                help.contains(needle),
                "{name} help is missing `{needle}`:\n{help}"
            );
        }
    }
}

#[test]
pub(super) fn cli_help_surface_matches_normalized_exact_snapshots() {
    macro_rules! guest_asset_help {
        () => {
            "kernel=Guest Linux kernel image path. Overrides CRUCIBLE_KERNEL\nroot_image=Immutable guest root filesystem image path. Overrides CRUCIBLE_ROOT_IMAGE\ninitrd=Guest initrd image path. Overrides CRUCIBLE_INITRD\nkernel_cmdline=Kernel command-line prefix. Overrides CRUCIBLE_KERNEL_CMDLINE\nroot_image_format=Immutable guest root image format\nnode_root_image=Override the immutable root image for one VM node (`NODE=PATH`, repeatable)\nnode_kernel=Override the guest kernel for one VM node (`NODE=PATH`, repeatable)\nnode_initrd=Override the initrd for one VM node (`NODE=PATH`, repeatable)\nrun_state_root=Durable run-state recovery directory. Overrides CRUCIBLE_RUN_STATE_ROOT\n"
        };
    }
    macro_rules! stage_help {
        () => {
            "stage=Stage a host binary or directory over deterministic 9p (`[NODE=]PATH`, repeatable)\nstage_cmd=Guest executable path invoked inside `/mnt/crucible` after setup-complete\n"
        };
    }
    macro_rules! execution_limits_help {
        () => {
            "max_quantum_ticks=Cap simulation ticks per scheduler quantum\ncompletion_timeout=Wall-clock completion timeout for VM and observer waits\nqmp_timeout=Wall-clock timeout for QMP monitor greeting and commands\nqueue_capacity=Capacity of the QEMU event and command queues\nmax_console_bytes=Maximum retained console observation bytes per VM node\n"
        };
    }
    macro_rules! campaign_limits_help {
        () => {
            "max_choices=Maximum discovered choices admitted per guarded campaign run\nrepository_max_bytes=Maximum campaign repository storage bytes for a guarded run\nmax_supervisor_steps=Maximum supervisor iterations per guarded campaign run\nplanner_scan_limit=Maximum items scanned per planner step in a guarded campaign run\nexecutor_scan_limit=Maximum queued attempts scanned per executor pass in a guarded campaign run\n"
        };
    }
    macro_rules! resource_limits_help {
        () => {
            "max_resident_bytes=Maximum resident memory bytes admitted per attempt\nmax_disk_bytes=Maximum writable disk bytes admitted per attempt\nmax_checkpoint_bytes=Maximum checkpoint closure bytes admitted per attempt\nmax_workers=Maximum concurrent host worker threads for VM and executor pools\nexecutor_slots=Maximum concurrent executor slots admitted by the unprivileged pool\nfinish_timeout_ms=Graceful process termination timeout in milliseconds for unprivileged attempts\n"
        };
    }

    let snapshots = [
        (
            "run",
            &[
                "scenario",
                "until",
                "max_virtual_time",
                "max_quanta",
                "interactive",
                "save_on",
                "watch",
                "formal_model",
                "workload_oracle",
                "trace_profile",
                "trace_enable",
                "trace_disable",
                "oracle_mode",
                "oracle_encoding",
                "abstract_dedup",
                "guidance_order",
                "formal_resolution",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "stage",
                "stage_cmd",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
                "max_choices",
                "repository_max_bytes",
                "max_supervisor_steps",
                "planner_scan_limit",
                "executor_scan_limit",
                "max_resident_bytes",
                "max_disk_bytes",
                "max_checkpoint_bytes",
                "max_workers",
                "executor_slots",
                "finish_timeout_ms",
            ][..],
            concat!(
                "about=Run a scenario to completion (local or via a daemon)\nusage=Usage: crucible run [OPTIONS] <SCENARIO>\nscenario=Scenario file (the canonical TOML form) or its content hash\nuntil=Terminal condition. Default: quiescence\nmax_virtual_time=Stop with Timeout past this virtual time\nmax_quanta=Stop with Timeout at this scheduler-quantum boundary\ninteractive=Pause at genesis and drive the session interactively\nsave_on=Materialize a savepoint at the outcome. Default: never\nwatch=Stream the live status line alongside the trace\nformal_model=Built-in Lean formal model name to attach (repeatable)\nworkload_oracle=External workload formal oracle executable path (repeatable)\ntrace_profile=Formal trace channel profile. Default: auto\ntrace_enable=Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`)\ntrace_disable=Disable one formal trace channel (`CHAN`)\noracle_mode=Reaction mode when a formal oracle reports a violation. Default: observe\noracle_encoding=Wire encoding negotiated with formal oracle processes. Default: ndjson\nabstract_dedup=Semantic abstract-state deduplication mode for guided exploration. Default: soft\nguidance_order=Frontier ordering for formal-guided graph search. Default: strategy-primary\nformal_resolution=Formal validation resolution level. Default: event\n",
                guest_asset_help!(),
                stage_help!(),
                execution_limits_help!(),
                campaign_limits_help!(),
                resource_limits_help!(),
            ),
        ),
        (
            "verify",
            &[
                "scenario",
                "runs",
                "adversarial",
                "bisect",
                "compare",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "stage",
                "stage_cmd",
            ][..],
            concat!(
                "about=Prove determinism: run N times, diff fingerprints + causal logs\nusage=Usage: crucible verify [OPTIONS] <SCENARIO|--compare <a> <b>>\nscenario=Scenario file (the canonical TOML form) or its content hash\nruns=Number of runs to compare. Default: 2\nadversarial=Run the full hostile host scheduling, clock, core, and I/O matrix\nbisect=On divergence, run divergence-bisection and print the report\ncompare=Diff two existing reproduction artifacts instead of running\n",
                guest_asset_help!(),
                stage_help!(),
            ),
        ),
        (
            "selftest",
            &["gates", "with_qemu", "corpus"][..],
            "about=Run the packaged determinism gates\nusage=Usage: crucible selftest [OPTIONS]\ngates=Gate subset to run\nwith_qemu=Execute the QEMU-backed gates\ncorpus=Test-only manifest of built-in fixture names\n",
        ),
        (
            "save",
            &[
                "scenario",
                "at",
                "label",
                "max_virtual_time",
                "property",
                "marker",
                "out",
                "checkpoint_store",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
            ][..],
            concat!(
                "about=Run to a savepoint and export it as a resumable checkpoint\nusage=Usage: crucible save [OPTIONS] --at <virtual-time|quiescence|property|marker> <SCENARIO>\nscenario=Scenario file (the canonical TOML form) or its content hash\nat=Where to stop and save. Required\nlabel=Human label for the savepoint\nmax_virtual_time=Coordinate for --at virtual-time\nproperty=Assertion selector for --at property\nmarker=Guest marker selector for --at marker\nout=Write the exported savepoint handle here. Default: --artifact-dir\ncheckpoint_store=Durable exact checkpoint store directory\n",
                guest_asset_help!(),
                execution_limits_help!(),
            ),
        ),
        (
            "resume",
            &[
                "savepoint",
                "until",
                "max_virtual_time",
                "max_quanta",
                "interactive",
                "watch",
                "checkpoint_store",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
            ][..],
            concat!(
                "about=Resume a run from a checkpoint or savepoint\nusage=Usage: crucible resume [OPTIONS] <SAVEPOINT>\nsavepoint=A current portable savepoint handle\nuntil=Terminal condition, as in `run`\nmax_virtual_time=Stop with Timeout past this virtual time\nmax_quanta=Stop with Timeout at this scheduler-quantum boundary\ninteractive=Drive the resumed session interactively (as in `run`)\nwatch=Stream the live status line\ncheckpoint_store=Durable exact checkpoint store directory\n",
                guest_asset_help!(),
                execution_limits_help!(),
            ),
        ),
        (
            "replay",
            &[
                "artifact",
                "check",
                "to",
                "bisect",
                "bounded_scheduler_preemption",
                "max_virtual_time",
                "max_quanta",
                "formal_model",
                "workload_oracle",
                "trace_profile",
                "trace_enable",
                "trace_disable",
                "oracle_mode",
                "oracle_encoding",
                "abstract_dedup",
                "guidance_order",
                "formal_resolution",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
            ][..],
            concat!(
                "about=Replay a reproduction artifact, bit-identically\nusage=Usage: crucible replay [OPTIONS] <ARTIFACT>\nartifact=A reproduction artifact or its content hash\ncheck=Assert the replayed canonical log is byte-identical to this one\nto=Validate a target savepoint handle\nbisect=Bisect this artifact against another\nbounded_scheduler_preemption=Inject and require authenticated bounded host scheduler preemption during live QEMU replay\nmax_virtual_time=Override the virtual-time ceiling during live replay\nmax_quanta=Override the scheduler-quantum ceiling during live replay\nformal_model=Built-in Lean formal model name to attach (repeatable)\nworkload_oracle=External workload formal oracle executable path (repeatable)\ntrace_profile=Formal trace channel profile. Default: auto\ntrace_enable=Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`)\ntrace_disable=Disable one formal trace channel (`CHAN`)\noracle_mode=Reaction mode when a formal oracle reports a violation. Default: observe\noracle_encoding=Wire encoding negotiated with formal oracle processes. Default: ndjson\nabstract_dedup=Semantic abstract-state deduplication mode for guided exploration. Default: soft\nguidance_order=Frontier ordering for formal-guided graph search. Default: strategy-primary\nformal_resolution=Formal validation resolution level. Default: event\n",
                guest_asset_help!(),
                execution_limits_help!(),
            ),
        ),
        (
            "search",
            &[
                "scenario",
                "strategy",
                "max_depth",
                "max_states",
                "max_virtual_time",
                "max_quanta",
                "on_violation",
                "findings_out",
                "minimize",
                "schedule_named_truths",
                "retained_evidence",
                "formal_model",
                "workload_oracle",
                "trace_profile",
                "trace_enable",
                "trace_disable",
                "oracle_mode",
                "oracle_encoding",
                "abstract_dedup",
                "guidance_order",
                "formal_resolution",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "stage",
                "stage_cmd",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
                "max_choices",
                "repository_max_bytes",
                "max_supervisor_steps",
                "planner_scan_limit",
                "executor_scan_limit",
                "max_resident_bytes",
                "max_disk_bytes",
                "max_checkpoint_bytes",
                "max_workers",
                "executor_slots",
                "finish_timeout_ms",
            ][..],
            concat!(
                "about=Drive state-space search over the schedule space\nusage=Usage: crucible search [OPTIONS] <SCENARIO>\nscenario=Scenario file (the canonical TOML form) or its content hash\nstrategy=Frontier expansion strategy\nmax_depth=Decision-depth bound\nmax_states=Budget on materialized states\nmax_virtual_time=Virtual-time ceiling per explored attempt\nmax_quanta=Scheduler-quantum ceiling per explored attempt\non_violation=Stop at the first finding, or collect findings within the search bound\nfindings_out=Write the signed findings ledger to this path\nminimize=Run causal delta-debugging minimization on discovered findings\nschedule_named_truths=Load schedule-named assertion truth data\nretained_evidence=Load backend-retained assertion evidence\nformal_model=Built-in Lean formal model name to attach (repeatable)\nworkload_oracle=External workload formal oracle executable path (repeatable)\ntrace_profile=Formal trace channel profile. Default: auto\ntrace_enable=Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`)\ntrace_disable=Disable one formal trace channel (`CHAN`)\noracle_mode=Reaction mode when a formal oracle reports a violation. Default: observe\noracle_encoding=Wire encoding negotiated with formal oracle processes. Default: ndjson\nabstract_dedup=Semantic abstract-state deduplication mode for guided exploration. Default: soft\nguidance_order=Frontier ordering for formal-guided graph search. Default: strategy-primary\nformal_resolution=Formal validation resolution level. Default: event\n",
                guest_asset_help!(),
                stage_help!(),
                execution_limits_help!(),
                campaign_limits_help!(),
                resource_limits_help!(),
            ),
        ),
        (
            "fuzz",
            &[
                "family",
                "family_flag",
                "runs",
                "max_virtual_time",
                "max_quanta",
                "coverage",
                "corpus",
                "on_violation",
                "findings_out",
                "minimize",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
                "max_choices",
                "repository_max_bytes",
                "max_supervisor_steps",
                "planner_scan_limit",
                "executor_scan_limit",
                "max_resident_bytes",
                "max_disk_bytes",
                "max_checkpoint_bytes",
                "max_workers",
                "executor_slots",
                "finish_timeout_ms",
            ][..],
            concat!(
                "about=Coverage-guided fuzzing over a scenario family\nusage=Usage: crucible fuzz [OPTIONS] <FAMILY|--family <path|hash>>\nfamily=A ScenarioFamily to sample\nfamily_flag=A ScenarioFamily to sample\nruns=Number of family instances to run\nmax_virtual_time=Virtual-time ceiling per fuzzed attempt\nmax_quanta=Scheduler-quantum ceiling per fuzzed attempt\ncoverage=Coverage signal guiding sampling\ncorpus=Seed/regression corpus directory\non_violation=Stop at the first finding, or collect findings within the run bound\nfindings_out=Write the signed findings ledger to this path\nminimize=Run causal delta-debugging minimization on discovered findings\n",
                guest_asset_help!(),
                execution_limits_help!(),
                campaign_limits_help!(),
                resource_limits_help!(),
            ),
        ),
        (
            "serve",
            &[
                "listen",
                "max_sessions",
                "production_qemu",
                "qemu_rendezvous_ticks",
                "qemu_quantum_budget",
                "read_only",
                "tls_cert",
                "tls_key",
                "client_ca",
                "trusted_unauthenticated_bind",
                "debug_role",
                "campaign_socket",
                "campaign_state",
                "campaign_policy",
                "campaign_store",
                "campaign_maintenance_interval_ms",
                "campaign_maintenance_write_back_transfers",
                "campaign_maintenance_s3_nodes",
                "campaign_maintenance_s3_uploads",
                "campaign_component_authority",
                "campaign_import_manifest",
                "campaign_runtime",
                "campaign_runtime_all",
                "campaign_executor_socket",
                "campaign_packaged_executor",
                "campaign_socket_mode",
                "shutdown_drain_timeout_ms",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
                "max_quantum_ticks",
                "completion_timeout",
                "qmp_timeout",
                "queue_capacity",
                "max_console_bytes",
                "max_resident_bytes",
                "max_disk_bytes",
                "max_checkpoint_bytes",
                "max_workers",
                "executor_slots",
                "finish_timeout_ms",
            ][..],
            concat!(
                "about=Run the daemon hosting the API\nusage=Usage: crucible serve [OPTIONS] <--listen <addr>|--campaign-socket <path>>\nlisten=Address to bind the API on\nmax_sessions=Concurrency cap on live sessions\nproduction_qemu=Host sessions with the packaged production QEMU lifecycle\nqemu_rendezvous_ticks=Cap production-QEMU RUNs at this exact simulation-tick interval\nqemu_quantum_budget=Limit the number of scheduler quanta in a production-QEMU session\nread_only=Accept only read-only API calls (query/watch); no mutate\ntls_cert=Server certificate chain for authenticated remote access\ntls_key=Server private key for authenticated remote access\nclient_ca=CA certificate used to authenticate remote clients\ntrusted_unauthenticated_bind=Permit cleartext access on this explicitly trusted bind address\ndebug_role=Map a client certificate fingerprint to debugger capabilities\ncampaign_socket=Host the local CampaignService on this managed Unix socket\ncampaign_state=Retain local campaign objects and refs below this existing directory\ncampaign_policy=Load the strict local campaign peer policy from this file\ncampaign_store=Load a strict composed campaign repository-store deployment\ncampaign_maintenance_interval_ms=Run bounded campaign-store maintenance at this fixed cadence\ncampaign_maintenance_write_back_transfers=Complete at most this many write-back transfers per maintenance pass\ncampaign_maintenance_s3_nodes=Visit at most this many S3 leaves per maintenance pass\ncampaign_maintenance_s3_uploads=Abort at most this many unfinished uploads per visited S3 leaf\ncampaign_component_authority=Load distinct planner/debugger component authority keys from this file\ncampaign_import_manifest=Import verified campaign creation artifacts before binding the socket\ncampaign_runtime=Attach the packaged planner and an authenticated local executor to a campaign\ncampaign_runtime_all=Attach every authenticated campaign in the bounded local catalog\ncampaign_executor_socket=Connect one attached campaign runtime to this owner-only Unix socket; repeat in runtime order unless a packaged pool shares one endpoint\ncampaign_packaged_executor=Start one scenario-catalogued packaged QEMU pool, optionally from a deployment file\ncampaign_socket_mode=Set the managed campaign socket's Unix permission bits in octal\nshutdown_drain_timeout_ms=Graceful HTTP/2 shutdown drain timeout in milliseconds\n",
                guest_asset_help!(),
                execution_limits_help!(),
                resource_limits_help!(),
            ),
        ),
        (
            "store",
            &[][..],
            "about=Inspect or maintain a configured content store\nusage=Usage: crucible store [OPTIONS] <COMMAND>\ncommand.status=Describe one exact admitted store graph without accessing object bytes\ncommand.ensure=Read and authenticate one complete object without repair or promotion\ncommand.verify=Authenticate every bounded physical placement in one stable generation\ncommand.gc=Plan, cancel, or apply stopped-owner campaign-store garbage collection\ncommand.transform=Plan or apply one exact physical storage transformation\ncommand.credentials=Reload and validate deployment credential capabilities\ncommand.cleanup=Reclaim unreachable incomplete physical material under a stopped owner\ncommand.repair=Repair one physical copy from an independently authenticated peer\ncommand.pack-9p=Pack a host file or directory into a canonical 9p tree in --store\ncommand.put-blob=Import a regular host file as a raw content-addressed blob in --store\n",
        ),
        (
            "debug",
            &[
                "target",
                "session",
                "at",
                "at_event",
                "at_failure",
                "at_checkpoint",
                "node",
                "gdb_listen",
                "read_only",
                "allow_mutate",
                "checkpoint_stride",
                "record_transcript",
                "guest_idle_timeout",
                "max_transcript_bytes",
                "startup_timeout",
                "formal_model",
                "workload_oracle",
                "trace_profile",
                "trace_enable",
                "trace_disable",
                "oracle_mode",
                "oracle_encoding",
                "abstract_dedup",
                "guidance_order",
                "formal_resolution",
                "kernel",
                "root_image",
                "initrd",
                "kernel_cmdline",
                "root_image_format",
                "node_root_image",
                "node_kernel",
                "node_initrd",
                "run_state_root",
            ][..],
            concat!(
                "about=Open the time-travel debugger\nusage=Usage: crucible debug [OPTIONS] <ARTIFACT|SAVEPOINT|--session <SESSION>> [COMMAND]\ntarget=Attach to this artifact or savepoint\nsession=Attach to a running daemon session by id:epoch:64-lowercase-hex-seed\nat=Open at a virtual-time or node-icount coordinate\nat_event=Open at this event-log sequence\nat_failure=Open at the recorded failure point\nat_checkpoint=Open at this checkpoint content address\nnode=Attach this node's gdbstub\ngdb_listen=Listen for gdb-protocol clients here\nread_only=Keep the canonical run read-only\nallow_mutate=Authorize an explicit non-canonical debug fork\ncheckpoint_stride=Bound reverse-step replay distance\nrecord_transcript=Record the non-canonical guest channel to a new transcript file\nguest_idle_timeout=Fail when the guest agent produces no response for this duration\nmax_transcript_bytes=Maximum guest channel transcript size in bytes\nstartup_timeout=Wall-clock timeout while waiting for local debug session startup\nformal_model=Built-in Lean formal model name to attach (repeatable)\nworkload_oracle=External workload formal oracle executable path (repeatable)\ntrace_profile=Formal trace channel profile. Default: auto\ntrace_enable=Enable one formal trace channel with optional byte cap (`CHAN[:CAP]`)\ntrace_disable=Disable one formal trace channel (`CHAN`)\noracle_mode=Reaction mode when a formal oracle reports a violation. Default: observe\noracle_encoding=Wire encoding negotiated with formal oracle processes. Default: ndjson\nabstract_dedup=Semantic abstract-state deduplication mode for guided exploration. Default: soft\nguidance_order=Frontier ordering for formal-guided graph search. Default: strategy-primary\nformal_resolution=Formal validation resolution level. Default: event\n",
                guest_asset_help!(),
                "command.attach-gdb=Open the mediated gdbstub channel\ncommand.fork-debug=Explicitly fork a non-canonical whole-world debug branch\ncommand.goto=Move to another debug coordinate\ncommand.reverse-step=Step backward by one deterministic grain\ncommand.reverse-continue=Continue backward to a matching condition\ncommand.exec=Execute an argv-based command through the guest debug agent\ncommand.pty=Open an interactive command on a guest PTY\ncommand.ssh=Bridge stdin/stdout to the guest agent's configured SSH server\n",
            ),
        ),
    ];

    let command = Cli::command();
    for (name, argument_ids, expected) in snapshots {
        let actual = normalized_subcommand_help_snapshot(&command, name, argument_ids);
        assert_eq!(actual, expected, "normalized `{name}` help drifted");
    }
}

pub(super) fn normalized_subcommand_help_snapshot(
    command: &clap::Command,
    name: &str,
    argument_ids: &[&str],
) -> String {
    let mut command = command.clone();
    command.build();
    let mut subcommand = command
        .find_subcommand(name)
        .unwrap_or_else(|| panic!("{name} subcommand must be registered"))
        .clone()
        .bin_name(format!("crucible {name}"));
    let about = subcommand
        .get_about()
        .unwrap_or_else(|| panic!("{name} subcommand must have help copy"))
        .to_string();
    let visible_local_argument_ids = subcommand
        .get_arguments()
        .filter(|argument| {
            !argument.is_global_set()
                && !argument.is_hide_set()
                && !matches!(argument.get_id().as_str(), "help" | "version")
        })
        .map(|argument| argument.get_id().as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        visible_local_argument_ids, argument_ids,
        "normalized `{name}` snapshot must enumerate every visible local argument exactly"
    );
    let usage = subcommand.render_usage().to_string();
    let mut snapshot = format!(
        "about={}\nusage={}\n",
        normalize_help_text(&about),
        normalize_help_text(&usage)
    );
    for id in argument_ids {
        let argument = subcommand
            .get_arguments()
            .find(|argument| argument.get_id().as_str() == *id)
            .unwrap_or_else(|| panic!("{name} help must contain `{id}`"));
        let help = argument
            .get_help()
            .unwrap_or_else(|| panic!("{name}.{id} must have user-facing help"));
        snapshot.push_str(id);
        snapshot.push('=');
        snapshot.push_str(&normalize_help_text(&help.to_string()));
        snapshot.push('\n');
    }
    for nested in subcommand.get_subcommands() {
        let about = nested
            .get_about()
            .unwrap_or_else(|| panic!("{name}.{} must have help copy", nested.get_name()));
        snapshot.push_str("command.");
        snapshot.push_str(nested.get_name());
        snapshot.push('=');
        snapshot.push_str(&normalize_help_text(&about.to_string()));
        snapshot.push('\n');
    }
    snapshot
}

pub(super) fn normalize_help_text(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
pub(super) fn cli_parser_enforces_every_normatively_required_input() {
    for argv in [
        vec!["crucible", "run"],
        vec!["crucible", "verify"],
        vec!["crucible", "save", "builtin:happy-path.scn"],
        vec![
            "crucible",
            "save",
            "builtin:happy-path.scn",
            "--at",
            "virtual-time",
        ],
        vec![
            "crucible",
            "save",
            "builtin:happy-path.scn",
            "--at",
            "property",
        ],
        vec![
            "crucible",
            "save",
            "builtin:happy-path.scn",
            "--at",
            "marker",
        ],
        vec!["crucible", "resume"],
        vec![
            "crucible",
            "resume",
            "blake3:missing",
            "--until",
            "virtual-time",
        ],
        vec!["crucible", "search"],
        vec!["crucible", "fuzz"],
        vec!["crucible", "serve"],
        vec!["crucible", "debug"],
        vec!["crucible", "replay"],
    ] {
        let error = match Cli::try_parse_from(argv.clone()) {
            Ok(_) => panic!("missing required input parsed successfully for {argv:?}"),
            Err(error) => error,
        };
        assert_ne!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelp,
            "missing input unexpectedly rendered help for {argv:?}"
        );
        assert_eq!(
            cli_parse_error_exit_code(&error),
            64,
            "missing required input must be a usage error for {argv:?}"
        );
    }

    let packaged_serve = match Cli::try_parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--campaign-socket",
        "/tmp/campaign.sock",
        "--campaign-state",
        "/tmp/campaign-state",
        "--campaign-policy",
        "/tmp/campaign-policy",
        "--campaign-component-authority",
        "/tmp/component-authority",
        "--campaign-runtime",
        "attached",
        "--campaign-executor-socket",
        "/tmp/executor.sock",
        "--campaign-packaged-executor",
        "/tmp/executor.toml",
    ]) {
        Ok(cli) => cli,
        Err(error) => {
            panic!("packaged campaign execution uses production QEMU by default: {error}")
        }
    };
    let Commands::Serve(packaged_serve_args) = &packaged_serve.command else {
        panic!("expected serve command");
    };
    assert!(
        cli_verify_serve::validate_serve_invocation_for_backend(
            Backend::Double,
            packaged_serve_args,
        )
        .is_err(),
        "packaged campaign execution must reject --backend double"
    );

    assert!(Cli::try_parse_from(["crucible", "verify", "--compare", "left", "right"]).is_ok());
    assert!(Cli::try_parse_from(["crucible", "fuzz", "family.toml"]).is_ok());
    assert!(Cli::try_parse_from(["crucible", "fuzz", "--family", "blake3:family"]).is_ok());
    assert!(
        Cli::try_parse_from([
            "crucible",
            "--daemon",
            "127.0.0.1:9000",
            "debug",
            "--session",
            "7:12:1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .is_ok()
    );
    assert!(Cli::try_parse_from(["crucible", "serve", "--listen", "127.0.0.1:9000"]).is_ok());
}

#[test]
pub(super) fn cli_parser_requires_daemon_for_remote_transport_options() {
    for option in ["--daemon-ca", "--daemon-cert", "--daemon-key"] {
        let error = Cli::try_parse_from(["crucible", option, "credential.pem", "run", "case.toml"])
            .expect_err("daemon credential without --daemon must be rejected");
        assert_eq!(cli_parse_error_exit_code(&error), 64);
        assert!(error.to_string().contains("--daemon"));
    }

    let error = Cli::try_parse_from([
        "crucible",
        "--trusted-unauthenticated-daemon",
        "run",
        "case.toml",
    ])
    .expect_err("daemon trust override without --daemon must be rejected");
    assert_eq!(cli_parse_error_exit_code(&error), 64);
    assert!(error.to_string().contains("--daemon"));
}

#[test]
pub(super) fn cli_parser_enforces_normative_alternative_and_conflicting_inputs() {
    for argv in [
        vec![
            "crucible",
            "verify",
            "scenario.toml",
            "--compare",
            "left",
            "right",
        ],
        vec![
            "crucible",
            "fuzz",
            "family.toml",
            "--family",
            "blake3:family",
        ],
    ] {
        let error = match Cli::try_parse_from(argv.clone()) {
            Ok(_) => panic!("conflicting input parsed successfully for {argv:?}"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        assert_eq!(cli_parse_error_exit_code(&error), 64);
    }
}

#[test]
pub(super) fn cli_help_surface_rejects_unimplemented_future_flags() {
    for argv in [
        vec![
            "crucible",
            "replay",
            "case.crucible",
            "--future-replay-flag",
        ],
        vec!["crucible", "serve", "--unknown-serve-flag"],
    ] {
        assert!(
            Cli::try_parse_from(argv).is_err(),
            "future flag must stay rejected until command behavior implements it"
        );
    }

    let serve = Cli::parse_from(["crucible", "serve", "--listen", "127.0.0.1:9001"]);
    let Commands::Serve(args) = serve.command else {
        panic!("expected serve command");
    };
    assert_eq!(args.listen.as_deref(), Some("127.0.0.1:9001"));

    let max_sessions_serve = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:9000",
        "--max-sessions",
        "2",
    ]);
    let Commands::Serve(args) = &max_sessions_serve.command else {
        panic!("expected serve command");
    };
    assert_eq!(args.max_sessions, Some(2));

    let zero_max_sessions = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:9000",
        "--max-sessions",
        "0",
    ]);
    let Commands::Serve(args) = &zero_max_sessions.command else {
        panic!("expected serve command");
    };
    let error = match validate_serve_invocation(args) {
        Ok(_) => panic!("zero max sessions must be rejected before binding can start"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Usage(_)));
    assert_eq!(error.exit_code(), 64);
    assert!(error.to_string().contains("--max-sessions"));

    let zero_max_sessions_run = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:notaport",
        "--max-sessions",
        "0",
    ]);
    let Commands::Serve(args) = &zero_max_sessions_run.command else {
        panic!("expected serve command");
    };
    let error = match run_serve_invocation(&zero_max_sessions_run, args) {
        Ok(_) => panic!("zero max sessions must be rejected before binding can start"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Usage(_)));
    assert_eq!(error.exit_code(), 64);
    assert!(error.to_string().contains("--max-sessions"));

    let read_only_serve = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:9000",
        "--read-only",
    ]);
    let Commands::Serve(args) = read_only_serve.command else {
        panic!("expected serve command");
    };
    assert!(args.read_only);
}

#[test]
pub(super) fn trusted_serve_debugging_does_not_enable_campaign_worker_gdbstubs() {
    let cli = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trusted-unauthenticated-bind",
    ]);
    let Commands::Serve(args) = &cli.command else {
        panic!("expected serve command");
    };
    let authorization = debug_authorization_policy(args)
        .unwrap_or_else(|error| panic!("trusted serve authorization should parse: {error}"));
    let campaign_config = crucible_daemon::ProductionVmLifecycleConfig::new(
        "/aos/bin/qemu-system-x86_64",
        "/aos/lib/crucible-plugin.so",
        "/aos/kernel",
        "/aos/root.raw",
        "/run/crucible",
    );
    let session_config =
        production_session_lifecycle_config(campaign_config.clone(), &authorization);

    assert!(!campaign_config.debug_gdbstubs_enabled());
    assert!(session_config.debug_gdbstubs_enabled());
}

#[test]
pub(super) fn mtls_serve_without_debug_roles_omits_session_fingerprints() {
    let cli = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--tls-cert",
        "/run/server.pem",
        "--tls-key",
        "/run/server-key.pem",
        "--client-ca",
        "/run/ca.pem",
    ]);
    let Commands::Serve(args) = &cli.command else {
        panic!("expected serve command");
    };
    let authorization = debug_authorization_policy(args)
        .unwrap_or_else(|error| panic!("mTLS serve authorization should parse: {error}"));
    let campaign_config = crucible_daemon::ProductionVmLifecycleConfig::new(
        "/aos/bin/qemu-system-x86_64",
        "/aos/lib/crucible-plugin.so",
        "/aos/kernel",
        "/aos/root.raw",
        "/run/crucible",
    );

    let session_config = production_session_lifecycle_config(campaign_config, &authorization);
    assert!(!session_config.debug_gdbstubs_enabled());
}

#[test]
pub(super) fn cli_serve_shutdown_and_bind_errors_follow_exit_contract() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| panic!("current-thread runtime should build: {error}"));

    let clean_shutdown = Cli::parse_from([
        "crucible",
        "--quiet",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--max-sessions",
        "1",
        "--trusted-unauthenticated-bind",
    ]);
    let Commands::Serve(args) = &clean_shutdown.command else {
        panic!("expected serve command");
    };
    runtime
        .block_on(run_serve_invocation_until_shutdown(
            &clean_shutdown,
            args,
            async { Ok(()) },
        ))
        .unwrap_or_else(|error| panic!("injected serve shutdown should exit cleanly: {error}"));

    let shutdown_error_cli = Cli::parse_from([
        "crucible",
        "--quiet",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trusted-unauthenticated-bind",
    ]);
    let Commands::Serve(args) = &shutdown_error_cli.command else {
        panic!("expected serve command");
    };
    let error = match runtime.block_on(run_serve_invocation_until_shutdown(
        &shutdown_error_cli,
        args,
        async { Err(serve_error("serve shutdown signal error: injected")) },
    )) {
        Ok(_) => panic!("serve shutdown signal errors must fail the invocation"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Serve(_)));
    assert_eq!(error.exit_code(), 3);
    assert!(error.to_string().contains("serve shutdown signal error"));

    let bind_error = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:70000",
        "--trusted-unauthenticated-bind",
    ]);
    let Commands::Serve(args) = &bind_error.command else {
        panic!("expected serve command");
    };
    let error = match run_serve_invocation(&bind_error, args) {
        Ok(_) => panic!("invalid serve listen address must fail before serving"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Serve(_)));
    assert_eq!(error.exit_code(), 3);
    assert!(error.to_string().contains("serve bind error"));
}

#[test]
pub(super) fn cli_serve_campaign_profile_is_exact_and_restart_safe() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    use crucible_campaign::{
        CampaignClient, CampaignClientError, CampaignName, CampaignPrincipal,
        CampaignServiceFailure, GetCampaignRequest,
    };
    use crucible_daemon::{LoopbackCampaignService, LoopbackCampaignTimeouts};

    let directory = tempfile::tempdir().expect("campaign serve directory");
    fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("secure campaign serve directory");
    let metadata = fs::metadata(directory.path()).expect("campaign serve metadata");
    let socket = directory.path().join("campaign.sock");
    let state = directory.path().join("state");
    fs::create_dir(&state).expect("campaign state directory");
    fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .expect("secure campaign state");
    let policy = directory.path().join("policy.toml");
    fs::write(
        &policy,
        format!(
            r#"schema = "crucible.campaign-local-policy"
version = 1

[[bindings]]
user_id = {}
group_id = {}
principal = "operator"

[[grants]]
principal = "operator"
operation = "get-campaign"
campaign = "*"
"#,
            metadata.uid(),
            metadata.gid()
        ),
    )
    .expect("campaign policy");
    fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600))
        .expect("secure campaign policy");
    let component_authority = directory.path().join("component-authorities.bin");
    let mut component_authority_bytes = Vec::from(*b"CRUCCA01");
    component_authority_bytes.extend_from_slice(&[0x31; 32]);
    component_authority_bytes.extend_from_slice(&[0x73; 32]);
    fs::write(&component_authority, component_authority_bytes)
        .expect("campaign component authority");
    fs::set_permissions(&component_authority, std::fs::Permissions::from_mode(0o600))
        .expect("secure component authority");
    let scenario = crucible_engine::happy_path_scenario()
        .expect("happy-path scenario")
        .scenario;
    let scenario_path = directory.path().join("scenario.bin");
    fs::write(&scenario_path, scenario.to_compact_binary()).expect("campaign scenario import");
    fs::set_permissions(&scenario_path, std::fs::Permissions::from_mode(0o600))
        .expect("secure scenario import");
    let schedule_path = directory.path().join("schedule.bin");
    fs::write(
        &schedule_path,
        crucible_engine::Schedule::empty().to_compact_binary(),
    )
    .expect("campaign schedule import");
    fs::set_permissions(&schedule_path, std::fs::Permissions::from_mode(0o600))
        .expect("secure schedule import");
    let manifest = directory.path().join("campaign-import.toml");
    fs::write(
        &manifest,
        format!(
            r#"schema = "crucible.campaign-import"
version = 1

[[configuration]]
scenario = {:?}
schedule = {:?}
"#,
            scenario_path, schedule_path
        ),
    )
    .expect("campaign import manifest");
    fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o600))
        .expect("secure import manifest");

    let cli = Cli::parse_from([
        "crucible",
        "--quiet",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trusted-unauthenticated-bind",
        "--campaign-socket",
        socket.to_str().expect("socket path"),
        "--campaign-state",
        state.to_str().expect("state path"),
        "--campaign-policy",
        policy.to_str().expect("policy path"),
        "--campaign-component-authority",
        component_authority
            .to_str()
            .expect("component authority path"),
        "--campaign-import-manifest",
        manifest.to_str().expect("manifest path"),
    ]);
    let Commands::Serve(args) = &cli.command else {
        panic!("expected serve command");
    };
    assert_eq!(args.campaign_socket_mode, 0o600);
    validate_serve_invocation(args).expect("valid campaign serve profile");
    let request = GetCampaignRequest::new(
        CampaignPrincipal::new("operator").expect("campaign principal"),
        CampaignName::new("absent").expect("campaign name"),
    )
    .expect("campaign get request");
    let campaign_socket = socket.clone();
    let shutdown = async move {
        let mut attempts = 0_u16;
        let stream = loop {
            match UnixStream::connect(&campaign_socket) {
                Ok(stream) => break stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    attempts = attempts.saturating_add(1);
                    if attempts == 1_000 {
                        return Err(serve_error("campaign test connection timed out"));
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(error) => {
                    return Err(serve_error(format!(
                        "campaign test connection error: {error}"
                    )));
                }
            }
        };
        let service =
            LoopbackCampaignService::with_timeouts(stream, LoopbackCampaignTimeouts::default())
                .map_err(|error| serve_error(format!("campaign test client error: {error}")))?;
        let client = CampaignClient::new(service);
        assert!(matches!(
            client.get_campaign(&request),
            Err(CampaignClientError::Service(
                CampaignServiceFailure::NotFound
            ))
        ));
        Ok(())
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("campaign serve runtime");
    runtime
        .block_on(run_serve_invocation_until_shutdown(&cli, args, shutdown))
        .expect("campaign and lifecycle services stop together");
    assert!(!socket.exists());
    assert!(state.join("objects").is_dir());
    assert!(state.join("refs").is_dir());

    runtime
        .block_on(run_serve_invocation_until_shutdown(&cli, args, async {
            Ok(())
        }))
        .expect("campaign service restarts over durable state");
    assert!(!socket.exists());

    let mut invalid_authority_bytes = Vec::from(*b"CRUCCA01");
    invalid_authority_bytes.extend_from_slice(&[0x31; 32]);
    invalid_authority_bytes.extend_from_slice(&[0x31; 32]);
    fs::write(&component_authority, invalid_authority_bytes).expect("replace component authority");
    let error = match open_local_campaign_service(args, None, None, None) {
        Ok(_) => panic!("equal component authorities must fail before bind"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Serve(_)));
    assert!(
        error
            .to_string()
            .contains("component-authority file is invalid")
    );
    assert!(!socket.exists());
}

#[test]
pub(super) fn cli_campaign_import_failure_precedes_socket_bind() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let directory = tempfile::tempdir().expect("campaign import directory");
    fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
        .expect("secure campaign import directory");
    let metadata = fs::metadata(directory.path()).expect("campaign import metadata");
    let socket = directory.path().join("campaign.sock");
    let state = directory.path().join("state");
    fs::create_dir(&state).expect("campaign state directory");
    fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
        .expect("secure campaign state");
    let policy = directory.path().join("policy.toml");
    fs::write(
        &policy,
        format!(
            r#"schema = "crucible.campaign-local-policy"
version = 1

[[bindings]]
user_id = {}
group_id = {}
principal = "operator"
"#,
            metadata.uid(),
            metadata.gid()
        ),
    )
    .expect("campaign policy");
    fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o600))
        .expect("secure campaign policy");
    let manifest = directory.path().join("campaign-import.toml");
    fs::write(&manifest, b"schema = [").expect("malformed import manifest");
    fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o600))
        .expect("secure import manifest");

    let cli = Cli::parse_from([
        "crucible",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--trusted-unauthenticated-bind",
        "--campaign-socket",
        socket.to_str().expect("socket path"),
        "--campaign-state",
        state.to_str().expect("state path"),
        "--campaign-policy",
        policy.to_str().expect("policy path"),
        "--campaign-import-manifest",
        manifest.to_str().expect("manifest path"),
    ]);
    let Commands::Serve(args) = &cli.command else {
        panic!("expected serve command");
    };
    let error = match open_local_campaign_service(args, None, None, None) {
        Ok(_) => panic!("malformed campaign import must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Serve(_)));
    assert!(error.to_string().contains("campaign import error"));
    assert!(!socket.exists());
}

#[test]
pub(super) fn cli_serve_quantum_budget_requires_production_qemu_and_positive_limit() {
    for argv in [
        vec![
            "crucible",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
            "--qemu-quantum-budget",
            "0",
            "--production-qemu",
        ],
        vec![
            "crucible",
            "--backend",
            "double",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
            "--qemu-quantum-budget",
            "250000",
        ],
    ] {
        let cli = Cli::parse_from(argv);
        let Commands::Serve(args) = &cli.command else {
            panic!("expected serve command");
        };
        assert!(matches!(
            validate_serve_invocation_for_backend(cli.backend, args),
            Err(CliError::Usage(_))
        ));
    }

    for argv in [
        vec![
            "crucible",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
            "--qemu-quantum-budget",
            "250000",
        ],
        vec![
            "crucible",
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
            "--production-qemu",
            "--qemu-quantum-budget",
            "250000",
        ],
    ] {
        let cli = Cli::parse_from(argv);
        let Commands::Serve(args) = &cli.command else {
            panic!("expected serve command");
        };
        validate_serve_invocation_for_backend(cli.backend, args)
            .expect("positive production-QEMU budget");
    }
}

#[test]
pub(super) fn cli_serve_campaign_profile_rejects_partial_or_invalid_input() {
    let base = ["crucible", "serve", "--listen", "127.0.0.1:0"];
    let campaign_base = [
        "--campaign-socket",
        "/tmp/campaign.sock",
        "--campaign-state",
        "/tmp/campaign-state",
        "--campaign-policy",
        "/tmp/campaign-policy",
    ];
    let authority_base = [
        "--trusted-unauthenticated-bind",
        "--campaign-socket",
        "/tmp/campaign.sock",
        "--campaign-state",
        "/tmp/campaign-state",
        "--campaign-policy",
        "/tmp/campaign-policy",
        "--campaign-component-authority",
        "/tmp/component-authority",
    ];
    let build_argv = |prefixes: &[&[&'static str]], extra: &[&'static str]| -> Vec<&'static str> {
        let mut argv = base.to_vec();
        for prefix in prefixes {
            argv.extend_from_slice(prefix);
        }
        argv.extend_from_slice(extra);
        argv
    };
    let parse_serve = |argv: Vec<&str>| -> ServeArgs {
        let cli = Cli::parse_from(argv);
        let Commands::Serve(args) = cli.command else {
            panic!("expected serve command");
        };
        args
    };

    for extra in [
        &["--campaign-socket", "/tmp/campaign.sock"][..],
        &[
            "--campaign-socket",
            "/tmp/campaign.sock",
            "--campaign-state",
            "/tmp/campaign-state",
        ][..],
    ] {
        assert!(matches!(
            validate_serve_invocation(&parse_serve(build_argv(&[], extra))),
            Err(CliError::Usage(_))
        ));
    }

    assert!(matches!(
        validate_serve_invocation(&parse_serve(build_argv(
            &[&campaign_base],
            &["--campaign-socket-mode", "000"],
        ))),
        Err(CliError::Usage(_))
    ));
    assert!(
        Cli::try_parse_from(build_argv(
            &[&campaign_base],
            &["--campaign-socket-mode", "888"],
        ))
        .is_err()
    );

    let error = validate_serve_invocation(&parse_serve(build_argv(
        &[&["--trusted-unauthenticated-bind"], &campaign_base],
        &[
            "--campaign-store",
            "/tmp/campaign-store.toml",
            "--campaign-maintenance-interval-ms",
            "99",
        ],
    )))
    .expect_err("maintenance bounds must fail before deployment file I/O");
    assert!(matches!(error, CliError::Usage(_)));
    assert!(error.to_string().contains("outside 100ms..=24h"));

    validate_serve_invocation(&parse_serve(build_argv(
        &[&["--trusted-unauthenticated-bind"], &campaign_base],
        &[
            "--campaign-store",
            "/tmp/campaign-store.toml",
            "--campaign-maintenance-interval-ms",
            "100",
            "--campaign-maintenance-write-back-transfers",
            "65536",
            "--campaign-maintenance-s3-nodes",
            "256",
            "--campaign-maintenance-s3-uploads",
            "1000",
        ],
    )))
    .expect("maximum maintenance bounds are valid");

    for (prefixes, extra, msg) in [
        (
            &[][..],
            &["--campaign-maintenance-s3-uploads", "1"][..],
            "maintenance bounds require an explicit cadence",
        ),
        (
            &[][..],
            &[
                "--read-only",
                "--campaign-store",
                "/tmp/campaign-store.toml",
                "--campaign-maintenance-interval-ms",
                "100",
            ][..],
            "read-only service cannot schedule physical mutations",
        ),
        (
            &[&["--read-only"][..], &campaign_base[..]][..],
            &["--campaign-import-manifest", "/tmp/campaign-import.toml"][..],
            "read-only service cannot import campaign manifests",
        ),
        (
            &[][..],
            &["--campaign-runtime", "attached"][..],
            "runtime attachment must require its complete writable profile",
        ),
        (
            &[][..],
            &["--campaign-executor-socket", "/tmp/executor.sock"][..],
            "runtime attachment must require its complete writable profile",
        ),
        (
            &[][..],
            &[
                "--read-only",
                "--campaign-runtime",
                "attached",
                "--campaign-executor-socket",
                "/tmp/executor.sock",
            ][..],
            "runtime attachment must require its complete writable profile",
        ),
        (
            &[
                &["--production-qemu"][..],
                &campaign_base[..],
                &["--campaign-component-authority", "/tmp/component-authority"][..],
            ][..],
            &[
                "--campaign-runtime-all",
                "--campaign-runtime",
                "alpha",
                "--campaign-executor-socket",
                "/tmp/shared-executor.sock",
                "--campaign-packaged-executor",
                "/tmp/executor-deployment.toml",
            ][..],
            "--campaign-runtime-all conflicts with --campaign-runtime",
        ),
    ] {
        assert!(
            Cli::try_parse_from(build_argv(prefixes, extra)).is_err(),
            "{msg}"
        );
    }

    assert!(matches!(
        validate_serve_invocation(&parse_serve(build_argv(
            &[&campaign_base],
            &[
                "--campaign-component-authority",
                "/tmp/component-authority",
                "--campaign-runtime",
                "bad:name",
                "--campaign-executor-socket",
                "/tmp/executor.sock",
            ],
        ))),
        Err(CliError::Usage(_))
    ));

    let multiple = parse_serve(build_argv(
        &[&authority_base],
        &[
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/executor-alpha.sock",
            "--campaign-runtime",
            "beta",
            "--campaign-executor-socket",
            "/tmp/executor-beta.sock",
        ],
    ));
    assert_eq!(multiple.campaign_runtime, ["alpha", "beta"]);
    assert_eq!(
        multiple.campaign_executor_socket,
        [
            PathBuf::from("/tmp/executor-alpha.sock"),
            PathBuf::from("/tmp/executor-beta.sock"),
        ]
    );
    validate_serve_invocation(&multiple).expect("two unique runtime pairs are valid");

    for invalid in [
        &[
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/executor-alpha.sock",
            "--campaign-runtime",
            "beta",
        ][..],
        &[
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/executor-alpha.sock",
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/executor-beta.sock",
        ][..],
        &[
            "--production-qemu",
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/executor-alpha.sock",
            "--campaign-runtime",
            "beta",
            "--campaign-executor-socket",
            "/tmp/executor-beta.sock",
            "--campaign-packaged-executor",
            "/tmp/executor-deployment.toml",
        ][..],
    ] {
        assert!(matches!(
            validate_serve_invocation(&parse_serve(build_argv(&[&authority_base], invalid))),
            Err(CliError::Usage(_))
        ));
    }

    validate_serve_invocation(&parse_serve(build_argv(
        &[&authority_base],
        &[
            "--production-qemu",
            "--campaign-runtime",
            "beta",
            "--campaign-executor-socket",
            "/tmp/shared-executor.sock",
            "--campaign-runtime",
            "alpha",
            "--campaign-executor-socket",
            "/tmp/shared-executor.sock",
            "--campaign-packaged-executor",
            "/tmp/executor-deployment.toml",
        ],
    )))
    .expect("shared packaged executor invocation");

    let discovered = parse_serve(build_argv(
        &[&authority_base],
        &[
            "--production-qemu",
            "--campaign-runtime-all",
            "--campaign-executor-socket",
            "/tmp/shared-executor.sock",
            "--campaign-packaged-executor",
            "/tmp/executor-deployment.toml",
        ],
    ));
    assert!(discovered.campaign_runtime_all);
    assert_eq!(
        discovered.campaign_packaged_executor,
        Some(Some(PathBuf::from("/tmp/executor-deployment.toml")))
    );
    validate_serve_invocation(&discovered).expect("automatic packaged runtime discovery");

    // Omitting both --listen and --campaign-socket is rejected at parse time and validation.
    assert!(Cli::try_parse_from(["crucible", "serve"]).is_err());
    let mut no_listener = discovered;
    no_listener.listen = None;
    no_listener.campaign_socket = None;
    assert!(matches!(
        validate_serve_invocation(&no_listener),
        Err(CliError::Usage(_))
    ));

    // Unix-socket-only serve without --listen or --trusted-unauthenticated-bind is valid,
    // including bare --campaign-packaged-executor with default executor socket.
    let unix_only = parse_serve(vec![
        "crucible",
        "serve",
        "--campaign-socket",
        "/tmp/campaign.sock",
        "--campaign-state",
        "/tmp/campaign-state",
        "--campaign-policy",
        "/tmp/campaign-policy",
        "--campaign-component-authority",
        "/tmp/component-authority",
        "--campaign-runtime-all",
        "--campaign-packaged-executor",
    ]);
    assert_eq!(unix_only.listen, None);
    assert_eq!(unix_only.campaign_packaged_executor, Some(None));
    assert!(unix_only.campaign_executor_socket.is_empty());
    validate_serve_invocation(&unix_only)
        .expect("unix-socket-only serve with bare unprivileged packaged executor is valid");
}

#[test]
pub(super) fn cli_campaign_executor_socket_requires_exact_owner_mode_and_identity() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    let directory = tempfile::tempdir().expect("executor socket directory");
    let socket = directory.path().join("executor.sock");
    let listener = UnixListener::bind(&socket).expect("executor listener");
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .expect("owner-only executor socket");
    let endpoint = campaign_executor_endpoint(&socket).expect("executor endpoint config");
    let stream = endpoint.connect().expect("authenticated executor socket");
    drop(stream);

    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))
        .expect("broaden executor socket mode");
    let endpoint = campaign_executor_endpoint(&socket).expect("executor endpoint config");
    assert!(endpoint.connect().is_err());
    drop(listener);

    let target = directory.path().join("target.sock");
    let _target_listener = UnixListener::bind(&target).expect("target listener");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600))
        .expect("owner-only target socket");
    let redirected = directory.path().join("redirected.sock");
    symlink(&target, &redirected).expect("executor socket symlink");
    let endpoint = campaign_executor_endpoint(&redirected).expect("executor endpoint config");
    assert!(endpoint.connect().is_err());

    let regular = directory.path().join("not-a-socket");
    fs::write(&regular, b"not a socket").expect("regular file");
    fs::set_permissions(&regular, fs::Permissions::from_mode(0o600))
        .expect("owner-only regular file");
    let endpoint = campaign_executor_endpoint(&regular).expect("executor endpoint config");
    assert!(endpoint.connect().is_err());
}

#[test]
pub(super) fn cli_hermetic_qemu_discovery_prefers_flags_then_env_then_aos_package_set()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new()?;
    let plugin_abi = required_qemu_plugin_abi();
    let (flag_qemu, flag_plugin) =
        qemu_artifacts_in_dir(&temp.path().join("flag"), "flag-qemu-build", &plugin_abi)?;
    let (env_qemu, env_plugin) =
        qemu_artifacts_in_dir(&temp.path().join("env"), "env-qemu-build", &plugin_abi)?;
    let (aos_qemu, aos_plugin) =
        qemu_artifacts_in_dir(&temp.path().join("aos"), "aos-qemu-build", &plugin_abi)?;
    let env = FakeQemuDiscoveryEnvironment {
        qemu: Some(env_qemu.clone()),
        plugin: Some(env_plugin.clone()),
    };
    let package_set = FakeAosQemuPackageSet {
        qemu: Some(PathBuf::from(&aos_qemu)),
        plugin: Some(PathBuf::from(&aos_plugin)),
    };

    let flag_cli = Cli::parse_from([
        "crucible",
        "--qemu",
        &flag_qemu,
        "--plugin",
        &flag_plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let flag_plan = plan_backend_selection_with_discovery(&flag_cli, &env, &package_set)?
        .expect("run should require backend selection");
    let Some(ResolvedLocalBackend::Qemu {
        qemu,
        plugin,
        qemu_source,
        plugin_source,
        ..
    }) = &flag_plan.resolved_backend
    else {
        panic!("flags should resolve QEMU");
    };
    assert_eq!(qemu, &PathBuf::from(&flag_qemu));
    assert_eq!(plugin, &PathBuf::from(&flag_plugin));
    assert_eq!(*qemu_source, QemuDiscoverySource::Flag);
    assert_eq!(*plugin_source, QemuDiscoverySource::Flag);
    assert!(flag_plan.satisfies_hermetic_discovery());

    let env_cli = Cli::parse_from(["crucible", "--backend", "qemu", "run", TEST_SCENARIO]);
    let env_plan = plan_backend_selection_with_discovery(&env_cli, &env, &package_set)?
        .expect("run should require backend selection");
    let Some(ResolvedLocalBackend::Qemu {
        qemu,
        plugin,
        qemu_source,
        plugin_source,
        ..
    }) = &env_plan.resolved_backend
    else {
        panic!("environment should resolve QEMU");
    };
    assert_eq!(qemu, &PathBuf::from(&env_qemu));
    assert_eq!(plugin, &PathBuf::from(&env_plugin));
    assert_eq!(*qemu_source, QemuDiscoverySource::Environment);
    assert_eq!(*plugin_source, QemuDiscoverySource::Environment);
    assert!(env_plan.satisfies_hermetic_discovery());

    let empty_env = FakeQemuDiscoveryEnvironment::default();
    let aos_cli = Cli::parse_from(["crucible", "run", TEST_SCENARIO]);
    let aos_plan = plan_backend_selection_with_discovery(&aos_cli, &empty_env, &package_set)?
        .expect("run should require backend selection");
    let Some(ResolvedLocalBackend::Qemu {
        qemu,
        plugin,
        qemu_source,
        plugin_source,
        ..
    }) = &aos_plan.resolved_backend
    else {
        panic!("AOS package set should resolve QEMU");
    };
    assert_eq!(qemu, &PathBuf::from(&aos_qemu));
    assert_eq!(plugin, &PathBuf::from(&aos_plugin));
    assert_eq!(*qemu_source, QemuDiscoverySource::AosPackageSet);
    assert_eq!(*plugin_source, QemuDiscoverySource::AosPackageSet);
    assert_eq!(
        aos_plan.reason,
        BackendSelectionReason::AutoQemuArtifactsSupplied
    );
    assert!(aos_plan.satisfies_hermetic_discovery());

    Ok(())
}

#[test]
pub(super) fn cli_hermetic_qemu_discovery_uses_compile_time_aos_package_hints()
-> Result<(), Box<dyn Error>> {
    let (Some(qemu_hint), Some(plugin_hint)) = (
        option_env!("CRUCIBLE_AOS_QEMU"),
        option_env!("CRUCIBLE_AOS_PLUGIN"),
    ) else {
        return Ok(());
    };
    let cli = Cli::parse_from(["crucible", "run", TEST_SCENARIO]);
    let plan = plan_backend_selection_with_discovery(
        &cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &CompileTimeAosQemuPackageSet,
    )?
    .expect("run should require backend selection");
    let Some(ResolvedLocalBackend::Qemu {
        qemu,
        plugin,
        qemu_source,
        plugin_source,
        ..
    }) = &plan.resolved_backend
    else {
        panic!("compile-time AOS hints should resolve QEMU");
    };

    assert_eq!(qemu, &PathBuf::from(qemu_hint));
    assert_eq!(plugin, &PathBuf::from(plugin_hint));
    assert_eq!(*qemu_source, QemuDiscoverySource::AosPackageSet);
    assert_eq!(*plugin_source, QemuDiscoverySource::AosPackageSet);
    assert_eq!(
        plan.reason,
        BackendSelectionReason::AutoQemuArtifactsSupplied
    );
    assert!(plan.satisfies_hermetic_discovery());

    Ok(())
}

#[test]
pub(super) fn cli_hermetic_qemu_discovery_fails_absent_or_mismatched_artifacts_with_exit_4()
-> Result<(), Box<dyn Error>> {
    let missing_cli = Cli::parse_from(["crucible", "--backend", "qemu", "run", TEST_SCENARIO]);
    let error = match plan_backend_selection_with_discovery(
        &missing_cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    ) {
        Ok(_) => panic!("explicit qemu without hermetic sources must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Backend(_)));
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains(CRUCIBLE_QEMU_ENV));
    assert!(error.to_string().contains("host $PATH QEMU is never used"));

    let temp = TempDir::new()?;
    let plugin_abi = required_qemu_plugin_abi();
    let shmem_abi_version = crucible_engine::SHMEM_ABI_VERSION;
    let (qemu, plugin) =
        qemu_artifacts_in_dir(&temp.path().join("mismatch"), "qemu-build-a", &plugin_abi)?;
    fs::write(
        temp.path()
            .join("mismatch")
            .join("crucible-qemu-plugin-build-info"),
        format!(
            "package=crucible-qemu-plugin\nqemu_build_id=qemu-build-b\nshmem_abi_version={shmem_abi_version}\nshmem_abi={plugin_abi}\nshmem_generated_header_hash=sha256-test-shmem-header\nplugin_abi={plugin_abi}\n"
        ),
    )?;
    let mismatch_cli = Cli::parse_from([
        "crucible",
        "--backend",
        "qemu",
        "--qemu",
        &qemu,
        "--plugin",
        &plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let error = match plan_backend_selection_with_discovery(
        &mismatch_cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    ) {
        Ok(_) => panic!("mismatched plugin must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Backend(_)));
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains("built for QEMU identity"));

    let (qemu, plugin) = qemu_artifacts_in_dir(
        &temp.path().join("shmem-mismatch"),
        "qemu-build-c",
        &plugin_abi,
    )?;
    fs::write(
        temp.path()
            .join("shmem-mismatch")
            .join("qemu-build-identity.env"),
        "qemu_plugins_enabled=true\nqemu_crucible_atomic_patch_applied=true\nqemu_sim_capability=qemu-crucible\nqemu_atomic_patch_hash=sha256-test-qemu-atomic-patch\nqemu_shmem_abi_version=999\nqemu_shmem_abi=crucible-shmem-abi-v999\nqemu_shmem_header=include/aos/crucible/crucible_shmem_abi.h\nqemu_shmem_header_hash=sha256-test-shmem-header\nqemu_build_id=qemu-build-c\n",
    )?;
    let mismatch_cli = Cli::parse_from([
        "crucible",
        "--backend",
        "qemu",
        "--qemu",
        &qemu,
        "--plugin",
        &plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let error = match plan_backend_selection_with_discovery(
        &mismatch_cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    ) {
        Ok(_) => panic!("mismatched QEMU shmem ABI must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Backend(_)));
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains("advertises shmem ABI"));

    let (qemu, plugin) = qemu_artifacts_in_dir(
        &temp.path().join("shmem-version-mismatch"),
        "qemu-build-d",
        &plugin_abi,
    )?;
    fs::write(
        temp.path()
            .join("shmem-version-mismatch")
            .join("qemu-build-identity.env"),
        "qemu_plugins_enabled=true\nqemu_crucible_atomic_patch_applied=true\nqemu_sim_capability=qemu-crucible\nqemu_atomic_patch_hash=sha256-test-qemu-atomic-patch\nqemu_shmem_abi_version=999\nqemu_shmem_abi=crucible-shmem-abi-v998\nqemu_shmem_header=include/aos/crucible/crucible_shmem_abi.h\nqemu_shmem_header_hash=sha256-test-shmem-header\nqemu_build_id=qemu-build-d\n",
    )?;
    let mismatch_cli = Cli::parse_from([
        "crucible",
        "--backend",
        "qemu",
        "--qemu",
        &qemu,
        "--plugin",
        &plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let error = match plan_backend_selection_with_discovery(
        &mismatch_cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    ) {
        Ok(_) => panic!("inconsistent QEMU shmem ABI version marker must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Backend(_)));
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains("qemu_shmem_abi_version"));

    let (qemu, plugin) = qemu_artifacts_in_dir(
        &temp.path().join("shmem-header-hash-mismatch"),
        "qemu-build-e",
        &plugin_abi,
    )?;
    fs::write(
        temp.path()
            .join("shmem-header-hash-mismatch")
            .join("crucible-qemu-plugin-build-info"),
        format!(
            "package=crucible-qemu-plugin\nqemu_build_id=qemu-build-e\nshmem_abi_version={shmem_abi_version}\nshmem_abi={plugin_abi}\nshmem_generated_header_hash=sha256-different-shmem-header\nplugin_abi={plugin_abi}\n"
        ),
    )?;
    let mismatch_cli = Cli::parse_from([
        "crucible",
        "--backend",
        "qemu",
        "--qemu",
        &qemu,
        "--plugin",
        &plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let error = match plan_backend_selection_with_discovery(
        &mismatch_cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    ) {
        Ok(_) => panic!("mismatched shmem generated-header hash must fail"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::Backend(_)));
    assert_eq!(error.exit_code(), 4);
    assert!(error.to_string().contains("shmem header hash"));

    Ok(())
}

#[test]
pub(super) fn cli_hermetic_qemu_discovery_pins_identity_into_failure_artifacts()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new()?;
    let plugin_abi = required_qemu_plugin_abi();
    let (qemu, plugin) = qemu_artifacts_in_dir(temp.path(), "artifact-qemu-build", &plugin_abi)?;
    let cli = Cli::parse_from([
        "crucible",
        "--backend",
        "qemu",
        "--qemu",
        &qemu,
        "--plugin",
        &plugin,
        "run",
        TEST_SCENARIO,
    ]);
    let backend_plan = plan_backend_selection_with_discovery(
        &cli,
        &FakeQemuDiscoveryEnvironment::default(),
        &FakeAosQemuPackageSet::default(),
    )?
    .expect("run should require backend selection");
    let bytes = mock_failure_reproduction_artifact_bytes_for_backend(
        0x0010_0005,
        backend_plan.resolved_backend.as_ref(),
    )?;
    let artifact = decode_reproduction_artifact(&bytes)?;

    assert_eq!(
        artifact.identity.qemu_build_id,
        content_address_bytes(b"artifact-qemu-build")
    );
    assert_eq!(
        artifact.identity.qemu_atomic_patch_hash,
        "sha256-test-qemu-atomic-patch"
    );
    assert_eq!(
        artifact.identity.shmem_abi_version,
        crucible_engine::SHMEM_ABI_VERSION.to_string()
    );
    assert_eq!(
        artifact.identity.guest_host_protocol_version,
        current_guest_host_protocol_version()
    );
    assert_eq!(artifact.identity.rpc_abi_version, current_rpc_abi_version());
    assert_eq!(artifact.identity.rpc_abi_build, current_rpc_abi_build());
    assert_eq!(artifact.identity.plugin_abi, plugin_abi);
    assert!(backend_plan.satisfies_hermetic_discovery());

    Ok(())
}

#[test]
pub(super) fn cli_save_workflow_plans_quiescence_and_virtual_time_savepoints()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new()?;
    let scenario = write_valid_run_scenario(&temp)?;
    let artifact_dir = temp.path().join("artifacts");
    let out = temp.path().join("release.crucible-savepoint");
    let cli = Cli::parse_from([
        String::from("crucible"),
        String::from("--artifact-dir"),
        artifact_dir.display().to_string(),
        String::from("save"),
        scenario.display().to_string(),
        String::from("--at"),
        String::from("quiescence"),
        String::from("--label"),
        String::from("release-candidate"),
        String::from("--out"),
        out.display().to_string(),
    ]);
    let Commands::Save(args) = &cli.command else {
        panic!("expected save command");
    };
    let plan = plan_save_invocation(args, temp.path(), &cli.artifact_dir)?;

    assert_eq!(plan.at, SaveAtArg::Quiescence);
    assert_eq!(plan.label, "release-candidate");
    assert_eq!(plan.output, SaveOutputTarget::Explicit(out));
    assert_eq!(plan.run_plan.save_policy, RunSavePolicy::Never);
    assert_eq!(
        plan.run_plan.terminal_condition,
        RunTerminalCondition::Quiescence
    );

    let quiescence_with_time = Cli::parse_from([
        String::from("crucible"),
        String::from("save"),
        scenario.display().to_string(),
        String::from("--at"),
        String::from("quiescence"),
        String::from("--max-virtual-time"),
        String::from("2ticks"),
    ]);
    let Commands::Save(args) = &quiescence_with_time.command else {
        panic!("expected save command");
    };
    let error = plan_save_invocation(args, temp.path(), temp.path())
        .expect_err("quiescence save must reject a virtual-time coordinate");
    assert!(matches!(error, CliError::Usage(_)));
    assert_eq!(error.exit_code(), 64);
    assert!(
        error
            .to_string()
            .contains("does not accept --max-virtual-time")
    );

    let virtual_time = Cli::parse_from([
        String::from("crucible"),
        String::from("save"),
        scenario.display().to_string(),
        String::from("--at"),
        String::from("virtual-time"),
        String::from("--max-virtual-time"),
        String::from("2ticks"),
    ]);
    let Commands::Save(args) = &virtual_time.command else {
        panic!("expected save command");
    };
    let plan = plan_save_invocation(args, temp.path(), temp.path())?;
    assert_eq!(plan.at, SaveAtArg::VirtualTime);
    assert_eq!(
        plan.run_plan.terminal_condition,
        RunTerminalCondition::VirtualTime
    );
    assert_eq!(plan.run_plan.max_virtual_time_ticks, Some(2));

    let property = Cli::parse_from([
        String::from("crucible"),
        String::from("save"),
        format!(
            "builtin:{}",
            crucible_engine::PARTITION_RECOVERY_SCENARIO_NAME
        ),
        String::from("--at"),
        String::from("property"),
        String::from("--property"),
        String::from("no-split-brain"),
    ]);
    let Commands::Save(args) = &property.command else {
        panic!("expected save command");
    };
    let plan = plan_save_invocation(args, temp.path(), temp.path())?;
    assert_eq!(plan.at, SaveAtArg::Property);
    assert_eq!(
        plan.selector,
        Some(SaveAtSelector::PropertyViolation {
            assertion: String::from("no-split-brain")
        })
    );
    assert_eq!(
        plan.run_plan.terminal_condition,
        RunTerminalCondition::Property
    );

    let marker = Cli::parse_from([
        String::from("crucible"),
        String::from("save"),
        format!(
            "builtin:{}",
            crucible_engine::PARTITION_RECOVERY_SCENARIO_NAME
        ),
        String::from("--at"),
        String::from("marker"),
        String::from("--marker"),
        String::from("compaction-started"),
    ]);
    let Commands::Save(args) = &marker.command else {
        panic!("expected save command");
    };
    let plan = plan_save_invocation(args, temp.path(), temp.path())?;
    assert_eq!(plan.at, SaveAtArg::Marker);
    assert_eq!(
        plan.selector,
        Some(SaveAtSelector::Marker {
            name: String::from("compaction-started")
        })
    );

    let unknown_property = Cli::parse_from([
        String::from("crucible"),
        String::from("save"),
        scenario.display().to_string(),
        String::from("--at"),
        String::from("property"),
        String::from("--property"),
        String::from("no-split-brain"),
    ]);
    let Commands::Save(args) = &unknown_property.command else {
        panic!("expected save command");
    };
    let error = match plan_save_invocation(args, temp.path(), temp.path()) {
        Ok(_) => panic!("property savepoint planning requires a declared assertion"),
        Err(error) => error,
    };
    assert!(matches!(error, CliError::InvalidScenario(_)));
    assert!(error.to_string().contains("not declared"));

    let error = match Cli::try_parse_from([
        String::from("crucible"),
        String::from("save"),
        scenario.display().to_string(),
    ]) {
        Ok(_) => panic!("save without --at must fail"),
        Err(error) => error,
    };
    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
    assert_eq!(cli_parse_error_exit_code(&error), 64);

    let error = match Cli::try_parse_from([
        String::from("crucible"),
        String::from("save"),
        scenario.display().to_string(),
        String::from("--at"),
        String::from("virtual-time"),
    ]) {
        Ok(_) => panic!("virtual-time save without coordinate must fail"),
        Err(error) => error,
    };
    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
    assert_eq!(cli_parse_error_exit_code(&error), 64);
    assert!(error.to_string().contains("--max-virtual-time"));

    for at in ["property", "marker"] {
        let error = match Cli::try_parse_from([
            String::from("crucible"),
            String::from("save"),
            scenario.display().to_string(),
            String::from("--at"),
            String::from(at),
        ]) {
            Ok(_) => panic!("{at} savepoint planning requires a concrete selector"),
            Err(error) => error,
        };
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        assert_eq!(cli_parse_error_exit_code(&error), 64);
        assert!(error.to_string().contains("required"));
    }

    Ok(())
}
#[path = "surface/backend_selection.rs"]
mod backend_selection;
#[path = "surface/debug_execution.rs"]
mod debug_execution;
