//! Top-level dispatch, status/UI views, and option validation for `aos maintain`.

mod cache_completion;
mod scan_completion;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity,
};
use aos_package_maintenance::workflow::TaskStatus;

use crate::options::{Cli, ColorChoice, MaintainArgs, MaintainCommand, ProgressChoice};

use super::lifecycle::{
    abandon_command, accept_command, clean_command, commit_command, diff_command, inspect_command,
    repair_command, resume_command, run_command, test_command,
};
use super::plan_cmd::{plan_command, refresh_hashes_command};
use super::pr_workflow::{
    handoff_command, observe_pr_command, prepare_pr_command, publish_pr_command,
};
use super::{
    JsonlStream, advisory, assess, completion, current_store, diagnostic, migrate, resolve_run,
    run_view_completion, state, tui,
};

use cache_completion::cached_completion;
pub(super) use cache_completion::snapshot_warning_banner;
use scan_completion::{run_inventory_command, run_scan_command};
#[cfg(test)]
pub(super) use scan_completion::{scan_completion, scan_diagnostics};

/// Dispatches one recognized package maintenance command to a typed completion.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// presentation result, which indicates a controller bug rather than an update
/// outcome.
pub async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    confinement: &dyn super::confinement::ConfinementProvider,
    printer: &Printer,
) -> Result<CommandCompletion> {
    if let Some(problem) = option_conflict(cli, args) {
        return completion(
            command_name(args),
            CommandDisposition::InvalidInvocation,
            CommandData::default(),
            vec![diagnostic(
                "maintain.invalid-output-mode",
                DiagnosticSeverity::Error,
                &problem,
            )],
            Vec::new(),
            Vec::new(),
        );
    }

    let stream = JsonlStream::new(args.jsonl);
    if !matches!(
        &args.command,
        Some(
            MaintainCommand::Inventory(_)
                | MaintainCommand::Scan(_)
                | MaintainCommand::Run(_)
                | MaintainCommand::Resume(_)
                | MaintainCommand::Test(_)
        )
    ) {
        stream.emit(
            command_name(args),
            None,
            TaskStatus::Running,
            activity_label(args).unwrap_or("Resolving local maintenance state"),
            None,
            None,
        )?;
    }

    let _activity = activity_label(args).map(|label| printer.activity(label));

    match &args.command {
        None => cached_completion("home", args, None),
        Some(MaintainCommand::Inventory(command)) => {
            run_inventory_command(cli, args, command, &stream)
        }
        Some(MaintainCommand::Scan(command)) => run_scan_command(cli, args, command, &stream).await,
        Some(MaintainCommand::Report(command)) => cached_completion("report", args, Some(command)),
        Some(MaintainCommand::Status(command)) => status_command(args, command),
        Some(MaintainCommand::Ui(command)) => ui_command(args, command).await,
        Some(MaintainCommand::Plan(command)) => plan_command(args, command),
        Some(MaintainCommand::RefreshHashes(command)) => {
            refresh_hashes_command(cli, command, printer).await
        }
        Some(MaintainCommand::Run(command)) => {
            run_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::Resume(command)) => {
            resume_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::Inspect(command)) => inspect_command(args, command),
        Some(MaintainCommand::Diff(command)) => diff_command(args, command),
        Some(MaintainCommand::Abandon(command)) => abandon_command(args, command),
        Some(MaintainCommand::Clean(command)) => clean_command(cli, args, command, printer),
        Some(MaintainCommand::Accept(command)) => {
            accept_command(cli, args, command, confinement, printer)
        }
        Some(MaintainCommand::Commit(command)) => commit_command(cli, args, command, printer),
        Some(MaintainCommand::Test(command)) => {
            test_command(args, command, confinement, printer, &stream)
        }
        Some(MaintainCommand::Repair(command)) => {
            repair_command(cli, args, command, confinement, printer, &stream).await
        }
        Some(MaintainCommand::PreparePr(command)) => prepare_pr_command(args, command),
        Some(MaintainCommand::PublishPr(command)) => {
            publish_pr_command(cli, args, command, printer).await
        }
        Some(MaintainCommand::ObservePr(command)) => observe_pr_command(args, command).await,
        Some(MaintainCommand::Handoff(command)) => handoff_command(cli, args, command, printer),
        Some(MaintainCommand::Advisory(command)) => {
            advisory::run(cli, args, command, printer).await
        }
        Some(MaintainCommand::Assess(command)) => assess::run(cli, args, command, printer).await,
        Some(MaintainCommand::Migrate(command)) => migrate::run(cli, args, command, printer),
    }
}

fn status_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainStatusArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    if let Some(query) = &command.run {
        let run = resolve_run(&store, query)?;
        return run_view_completion("status", &store, run, None);
    }
    let mut runs = store.list_runs()?;
    if command.active {
        runs.retain(|run| !run.state.is_terminal());
    }
    let mut values = BTreeMap::new();
    values.insert("runCount".to_string(), runs.len().to_string());
    values.insert(
        "activeRunCount".to_string(),
        runs.iter()
            .filter(|run| !run.state.is_terminal())
            .count()
            .to_string(),
    );
    completion(
        "status",
        CommandDisposition::Success,
        CommandData {
            values,
            runs,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

async fn ui_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainUiArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let runs = store.list_runs()?;
    let selected = command
        .run
        .as_deref()
        .map(|query| resolve_run(&store, query).map(|run| run.run_id))
        .transpose()?;
    let inventory = store.read_inventory()?;
    let discovery = store.read_discovery()?;
    let now = state::now_unix()?;
    let warning = snapshot_warning_banner(inventory.as_ref(), discovery.as_ref(), now)?;
    tui::run(runs.clone(), discovery, selected.as_ref(), warning).await?;
    completion(
        "ui",
        CommandDisposition::Success,
        CommandData {
            values: BTreeMap::from([("interactiveRendered".to_string(), "true".to_string())]),
            runs,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

pub(super) fn command_name(args: &MaintainArgs) -> &'static str {
    match &args.command {
        None => "home",
        Some(MaintainCommand::Inventory(_)) => "inventory",
        Some(MaintainCommand::Scan(_)) => "scan",
        Some(MaintainCommand::Report(_)) => "report",
        Some(MaintainCommand::Status(_)) => "status",
        Some(MaintainCommand::Ui(_)) => "ui",
        Some(MaintainCommand::Plan(_)) => "plan",
        Some(MaintainCommand::RefreshHashes(_)) => "refresh-hashes",
        Some(MaintainCommand::Run(_)) => "run",
        Some(MaintainCommand::Resume(_)) => "resume",
        Some(MaintainCommand::Inspect(_)) => "inspect",
        Some(MaintainCommand::Diff(_)) => "diff",
        Some(MaintainCommand::Abandon(_)) => "abandon",
        Some(MaintainCommand::Clean(_)) => "clean",
        Some(MaintainCommand::Accept(_)) => "accept",
        Some(MaintainCommand::Commit(_)) => "commit",
        Some(MaintainCommand::Test(_)) => "test",
        Some(MaintainCommand::Repair(_)) => "repair",
        Some(MaintainCommand::PreparePr(_)) => "prepare-pr",
        Some(MaintainCommand::PublishPr(_)) => "publish-pr",
        Some(MaintainCommand::ObservePr(_)) => "observe-pr",
        Some(MaintainCommand::Handoff(_)) => "handoff",
        Some(MaintainCommand::Advisory(command)) => advisory::command_name(command),
        Some(MaintainCommand::Assess(command)) => assess::command_name(command),
        Some(MaintainCommand::Migrate(_)) => "migrate",
    }
}

pub(super) fn activity_label(args: &MaintainArgs) -> Option<&'static str> {
    match args.command.as_ref()? {
        MaintainCommand::Inventory(_) => Some("Evaluating package maintenance inventory"),
        MaintainCommand::Scan(_) => Some("Checking direct upstreams and advisory evidence"),
        MaintainCommand::RefreshHashes(_) => Some("Refreshing fixed-output package hashes"),
        MaintainCommand::Test(_) => Some("Running the immutable package gate plan"),
        MaintainCommand::ObservePr(_) => Some("Refreshing exact-head pull-request evidence"),
        // Interactive confirmation commands manage per-step spinners so TTY
        // `[y/N]` prompts are never overwritten by a background spinner.
        MaintainCommand::Run(_)
        | MaintainCommand::Resume(_)
        | MaintainCommand::Repair(_)
        | MaintainCommand::PublishPr(_)
        | MaintainCommand::Ui(_)
        | MaintainCommand::Report(_)
        | MaintainCommand::Status(_)
        | MaintainCommand::Plan(_)
        | MaintainCommand::Inspect(_)
        | MaintainCommand::Diff(_)
        | MaintainCommand::Abandon(_)
        | MaintainCommand::Clean(_)
        | MaintainCommand::Accept(_)
        | MaintainCommand::Commit(_)
        | MaintainCommand::PreparePr(_)
        | MaintainCommand::Handoff(_)
        | MaintainCommand::Migrate(_) => None,
        MaintainCommand::Advisory(command) => advisory::activity_label(command),
        MaintainCommand::Assess(command) => assess::activity_label(command),
    }
}

pub(super) fn option_conflict(cli: &Cli, args: &MaintainArgs) -> Option<String> {
    if cli.json && args.jsonl {
        return Some("--json cannot be combined with --jsonl".to_string());
    }
    if let Some(MaintainCommand::Report(report)) = &args.command
        && report.outdated
        && report.unknown
    {
        return Some("--outdated cannot be combined with --unknown".to_string());
    }
    if let Some(MaintainCommand::Status(status)) = &args.command
        && status.run.is_some()
        && status.active
    {
        return Some("RUN cannot be combined with --active".to_string());
    }
    let machine = cli.json || args.jsonl;
    if machine
        && matches!(
            args.command,
            Some(MaintainCommand::Diff(ref command)) if command.patch
        )
    {
        return Some("--patch cannot be combined with JSON or JSONL output".to_string());
    }
    if matches!(args.command, Some(MaintainCommand::Ui(_))) {
        use std::io::IsTerminal as _;

        if machine || args.screen_reader {
            return Some("maintain ui requires human terminal output".to_string());
        }
        if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
            return Some("maintain ui requires interactive stdin and stdout terminals".to_string());
        }
    }
    if machine && !matches!(cli.progress, ProgressChoice::Auto | ProgressChoice::Off) {
        return Some("machine output requires --progress auto or --progress off".to_string());
    }
    if args.screen_reader && cli.progress == ProgressChoice::Tty {
        return Some("--screen-reader cannot be combined with --progress tty".to_string());
    }
    if args.screen_reader && cli.color == ColorChoice::Always {
        return Some("--screen-reader cannot be combined with --color always".to_string());
    }
    if std::env::var("TERM").is_ok_and(|term| term == "dumb") && cli.progress == ProgressChoice::Tty
    {
        return Some("TERM=dumb cannot be combined with --progress tty".to_string());
    }
    None
}
