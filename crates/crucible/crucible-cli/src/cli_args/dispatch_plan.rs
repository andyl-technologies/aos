//! CLI subcommand dispatch descriptors and invocation metadata.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum CliSubcommand {
    Run,
    Verify,
    Selftest,
    Save,
    Resume,
    Replay,
    Search,
    Fuzz,
    Triage,
    Debug,
    Serve,
    Campaign,
    Store,
    Scenario,
    Completions,
}

impl CliSubcommand {
    pub(crate) fn from_command(command: &Commands) -> Self {
        match command {
            Commands::Run(_) => Self::Run,
            Commands::Verify(_) => Self::Verify,
            Commands::Selftest(_) => Self::Selftest,
            Commands::Save(_) => Self::Save,
            Commands::Resume(_) => Self::Resume,
            Commands::Replay(_) => Self::Replay,
            Commands::Search(_) => Self::Search,
            Commands::Fuzz(_) => Self::Fuzz,
            Commands::Triage(_) => Self::Triage,
            Commands::Debug(_) => Self::Debug,
            Commands::Serve(_) => Self::Serve,
            Commands::Campaign(_) => Self::Campaign,
            Commands::Store(_) => Self::Store,
            Commands::Scenario(_) => Self::Scenario,
            Commands::Completions(_) => Self::Completions,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Verify => "verify",
            Self::Selftest => "selftest",
            Self::Save => "save",
            Self::Resume => "resume",
            Self::Replay => "replay",
            Self::Search => "search",
            Self::Fuzz => "fuzz",
            Self::Triage => "triage",
            Self::Debug => "debug",
            Self::Serve => "serve",
            Self::Campaign => "campaign",
            Self::Store => "store",
            Self::Scenario => "scenario",
            Self::Completions => "completions",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CliApiCall {
    Hello,
    ListScenarios,
    CreateSession,
    ListSessions,
    DestroySession,
    ControlAttach,
    ControlSend,
    WatchAttach,
    SendCommand,
    GetReproduction,
}

impl CliApiCall {
    const ALL: &'static [Self] = &[
        Self::Hello,
        Self::ListScenarios,
        Self::CreateSession,
        Self::ListSessions,
        Self::DestroySession,
        Self::ControlAttach,
        Self::ControlSend,
        Self::WatchAttach,
        Self::SendCommand,
        Self::GetReproduction,
    ];

    pub(crate) const fn control_client_method(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::ListScenarios => "list_scenarios",
            Self::CreateSession => "create_session",
            Self::ListSessions => "list_sessions",
            Self::DestroySession => "destroy_session",
            Self::ControlAttach => "control_attach",
            Self::ControlSend => "control_send",
            Self::WatchAttach => "watch_attach",
            Self::SendCommand => "send_command",
            Self::GetReproduction => "get_reproduction",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CliDelegatedDriver {
    SessionControlPlane,
    ControlApi,
    HarnessGateCatalog,
    ReplayOracle,
    ExplorationEngine,
    TriageEngine,
    TimeTravelDebugger,
    DaemonHost,
    CampaignService,
    StoreMaintenance,
    ScenarioAuthoring,
    ShellCompletionGenerator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CliStateReferenceKind {
    LocalSessionHandle,
    DaemonConnection,
    ContentAddressedStore,
    ReproductionArtifact,
    SavepointHandle,
    FindingsLedger,
    DebugCoordinate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CliThinWrapperPlan {
    pub(crate) subcommand: CliSubcommand,
    pub(crate) session_commands: Vec<SessionCommandKind>,
    pub(crate) api_calls: Vec<CliApiCall>,
    pub(crate) delegated_drivers: Vec<CliDelegatedDriver>,
    pub(crate) state_references: Vec<CliStateReferenceKind>,
}

pub(crate) fn plan_cli_invocation(cli: &Cli) -> CliThinWrapperPlan {
    let subcommand = CliSubcommand::from_command(&cli.command);
    let mut plan = match &cli.command {
        Commands::Run(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::Continue,
                SessionCommandKind::Query,
                SessionCommandKind::Stop,
            ],
            api_calls: vec![
                CliApiCall::Hello,
                CliApiCall::CreateSession,
                CliApiCall::WatchAttach,
                CliApiCall::SendCommand,
                CliApiCall::GetReproduction,
            ],
            delegated_drivers: vec![CliDelegatedDriver::SessionControlPlane],
            state_references: vec![CliStateReferenceKind::LocalSessionHandle],
        },
        Commands::Verify(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::Continue,
                SessionCommandKind::Query,
            ],
            api_calls: vec![CliApiCall::Hello, CliApiCall::CreateSession],
            delegated_drivers: vec![
                CliDelegatedDriver::SessionControlPlane,
                CliDelegatedDriver::ReplayOracle,
            ],
            state_references: vec![
                CliStateReferenceKind::ContentAddressedStore,
                CliStateReferenceKind::ReproductionArtifact,
            ],
        },
        Commands::Selftest(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::Continue,
                SessionCommandKind::Query,
            ],
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::HarnessGateCatalog],
            state_references: vec![CliStateReferenceKind::ContentAddressedStore],
        },
        Commands::Save(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::StepQuantum,
                SessionCommandKind::StepDuration,
                SessionCommandKind::SetBreakpoint,
                SessionCommandKind::CreateSavepoint,
                SessionCommandKind::Stop,
                SessionCommandKind::Query,
            ],
            api_calls: vec![
                CliApiCall::Hello,
                CliApiCall::CreateSession,
                CliApiCall::SendCommand,
            ],
            delegated_drivers: vec![
                CliDelegatedDriver::SessionControlPlane,
                CliDelegatedDriver::ReplayOracle,
            ],
            state_references: vec![
                CliStateReferenceKind::LocalSessionHandle,
                CliStateReferenceKind::ContentAddressedStore,
                CliStateReferenceKind::SavepointHandle,
            ],
        },
        Commands::Resume(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::StepQuantum,
                SessionCommandKind::StepDuration,
                SessionCommandKind::Continue,
                SessionCommandKind::Stop,
                SessionCommandKind::Query,
            ],
            api_calls: vec![
                CliApiCall::Hello,
                CliApiCall::CreateSession,
                CliApiCall::SendCommand,
            ],
            delegated_drivers: vec![CliDelegatedDriver::SessionControlPlane],
            state_references: vec![
                CliStateReferenceKind::SavepointHandle,
                CliStateReferenceKind::ContentAddressedStore,
            ],
        },
        Commands::Replay(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![SessionCommandKind::Start, SessionCommandKind::Continue],
            api_calls: Vec::new(),
            delegated_drivers: vec![
                CliDelegatedDriver::SessionControlPlane,
                CliDelegatedDriver::ReplayOracle,
            ],
            state_references: vec![
                CliStateReferenceKind::ReproductionArtifact,
                CliStateReferenceKind::ContentAddressedStore,
            ],
        },
        Commands::Search(_) | Commands::Fuzz(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::Continue,
                SessionCommandKind::Fork,
                SessionCommandKind::Query,
            ],
            api_calls: vec![
                CliApiCall::Hello,
                CliApiCall::CreateSession,
                CliApiCall::SendCommand,
            ],
            delegated_drivers: vec![
                CliDelegatedDriver::ExplorationEngine,
                CliDelegatedDriver::ReplayOracle,
            ],
            state_references: vec![
                CliStateReferenceKind::LocalSessionHandle,
                CliStateReferenceKind::ContentAddressedStore,
                CliStateReferenceKind::ReproductionArtifact,
            ],
        },
        Commands::Triage(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::TriageEngine],
            state_references: vec![
                CliStateReferenceKind::FindingsLedger,
                CliStateReferenceKind::ContentAddressedStore,
                CliStateReferenceKind::ReproductionArtifact,
            ],
        },
        Commands::Debug(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Query,
                SessionCommandKind::AttachGdb,
                SessionCommandKind::DebugGoto,
                SessionCommandKind::DebugReverseStep,
                SessionCommandKind::DebugReverseContinue,
                SessionCommandKind::DebugForkNonCanonical,
            ],
            api_calls: vec![
                CliApiCall::Hello,
                CliApiCall::ListSessions,
                CliApiCall::SendCommand,
            ],
            delegated_drivers: vec![
                CliDelegatedDriver::SessionControlPlane,
                CliDelegatedDriver::TimeTravelDebugger,
            ],
            state_references: vec![
                CliStateReferenceKind::ReproductionArtifact,
                CliStateReferenceKind::SavepointHandle,
                CliStateReferenceKind::DaemonConnection,
                CliStateReferenceKind::DebugCoordinate,
            ],
        },
        Commands::Serve(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: vec![
                SessionCommandKind::Start,
                SessionCommandKind::Continue,
                SessionCommandKind::Stop,
                SessionCommandKind::Query,
            ],
            api_calls: CliApiCall::ALL.to_vec(),
            delegated_drivers: vec![
                CliDelegatedDriver::DaemonHost,
                CliDelegatedDriver::ControlApi,
            ],
            state_references: vec![
                CliStateReferenceKind::DaemonConnection,
                CliStateReferenceKind::LocalSessionHandle,
            ],
        },
        Commands::Campaign(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::CampaignService],
            state_references: vec![CliStateReferenceKind::DaemonConnection],
        },
        Commands::Store(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::StoreMaintenance],
            state_references: vec![CliStateReferenceKind::ContentAddressedStore],
        },
        Commands::Scenario(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::ScenarioAuthoring],
            state_references: Vec::new(),
        },
        Commands::Completions(_) => CliThinWrapperPlan {
            subcommand,
            session_commands: Vec::new(),
            api_calls: Vec::new(),
            delegated_drivers: vec![CliDelegatedDriver::ShellCompletionGenerator],
            state_references: Vec::new(),
        },
    };

    if cli.daemon.is_some() && subcommand_uses_backend_selection(&cli.command) {
        plan.delegated_drivers.push(CliDelegatedDriver::ControlApi);
        plan.state_references
            .push(CliStateReferenceKind::DaemonConnection);
    }

    plan
}
