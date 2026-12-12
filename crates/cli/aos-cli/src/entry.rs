//! Process entry points shared by the AOS command-line programs.

use std::process;
use std::{ffi::OsStr, ffi::OsString, io::Write};

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser};

use crate::cli::{
    AbilityCommand, ApmCli, ApmCommand, AprCli, AprCommand, Cli, ColorChoice, Commands, DocCmd,
    GcCmd, MaintainArgs, MaintainCommand, ProgressChoice, TokenArgs,
};
use crate::commands;
use crate::error::CliError;
use aos_cli_ui::output::{Printer, ProgressMode};
use aos_nix::NixRunner;

/// Parses and runs the `aos` repository and system-development CLI.
pub async fn aos_main() {
    install_panic_hook("aos");
    let cli = Cli::parse();
    let (progress, color) = maintenance_output_policy(&cli);
    let daemon_default = matches!(&cli.command, Commands::Serve { .. });
    // Replay reserves stdout for exact transaction bytes, including on error.
    // Keep diagnostics on stderr even when global JSON output was requested.
    let native_replay = matches!(
        &cli.command,
        Commands::Ability { command } if matches!(command.as_ref(), AbilityCommand::Evaluate(_))
    );
    let session = CliSession::init(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.json && !native_replay,
        progress,
        color,
        daemon_default,
    );
    let exit_code = dispatch_aos(&cli, session.printer()).await;
    process::exit(exit_code);
}

/// Dispatches `aos` commands to their owning handlers and returns a process exit code.
///
/// `sandbox`, `terrane`, and `maintain` produce custom exit codes (and install
/// signal handling for `maintain`) directly; all other commands return a
/// `Result<()>` mapped through [`exit_code_for_result`].
async fn dispatch_aos(cli: &Cli, printer: &Printer) -> i32 {
    if !matches!(
        &cli.command,
        Commands::Sandbox { .. } | Commands::Terrane { .. } | Commands::Maintain(_)
    ) && let Err(err) = validate_container_runtime(&cli.command)
    {
        return handle_error(printer, err);
    }

    let result = match &cli.command {
        Commands::Sandbox { args } => {
            return aos_sandbox::cli_app::run_cli_with_options(
                "aos sandbox",
                args,
                aos_sandbox::cli_app::CliRunOptions { json: cli.json },
            );
        }
        Commands::Terrane { args } => return dispatch_terrane(cli, args),
        Commands::Maintain(args) => return dispatch_maintain(cli, args, printer).await,
        Commands::Completions { shell, command } => {
            commands::completions::run(*shell, *command);
            Ok(())
        }
        Commands::Ability { command } => commands::ability::run(command, printer).await,
        Commands::Serve { config } => commands::serve::run(printer, config).await,
        Commands::Fmt {
            check,
            nix: fmt_nix,
            rust,
            all,
            files,
        } => commands::fmt::run(printer, *check, *fmt_nix, *rust, *all, files),
        Commands::Token(args) => dispatch_token(args, printer).await,
        Commands::LanguageServer { system, documents } => {
            dispatch_language_server(*system, documents, printer).await
        }
        Commands::Cache { command } => commands::cache::run(printer, command).await,
        Commands::Hub { command } => commands::hub::run(printer, command).await,
        Commands::Image { command } => commands::image::run(command, printer).await,
        Commands::Container { command } => {
            commands::container::run(command, cli.verbose, printer).await
        }
        Commands::Vm { command } => commands::vm::run(command, printer),
        Commands::Doc { command } => dispatch_doc(cli, command, printer).await,
        Commands::Gc { command } => dispatch_gc(cli, command, printer).await,
        Commands::Build { .. }
        | Commands::Show { .. }
        | Commands::Graph { .. }
        | Commands::Lint { .. }
        | Commands::Test { .. }
        | Commands::Repl
        | Commands::WhyDepends { .. }
        | Commands::Profile { .. }
        | Commands::Prefetch { .. } => dispatch_nix_command(cli, printer).await,
    };

    exit_code_for_result(result, printer)
}

/// Forwards `aos terrane` invocations to the `terrane` executable and returns its exit code.
fn dispatch_terrane(cli: &Cli, args: &[String]) -> i32 {
    let mut forwarded = args.to_vec();
    if cli.json && !forwarded.iter().any(|a| a == "--json") {
        forwarded.push("--json".to_string());
    }
    match process::Command::new("terrane").args(&forwarded).status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(err) => {
            eprintln!("aos terrane: failed to execute `terrane`: {err}");
            127
        }
    }
}

/// Runs `aos maintain` and `aos maintain release` with `Ctrl-C` handling and custom exit codes.
async fn dispatch_maintain(cli: &Cli, args: &MaintainArgs, printer: &Printer) -> i32 {
    if let Some(MaintainCommand::Release { command }) = &args.command {
        let result = tokio::select! {
            result = run_release(cli, command, printer) => result,
            signal = tokio::signal::ctrl_c() => match signal {
                Ok(()) => Err(CliError::Interrupted {
                    message: "release interrupted; retained outputs can be resumed".to_string(),
                }
                .into()),
                Err(error) => Err(error.into()),
            },
        };
        return exit_code_for_result(result, printer);
    }

    let result = tokio::select! {
        result = commands::maintain::run(cli, args, printer) => result,
        signal = tokio::signal::ctrl_c() => match signal {
            Ok(()) => commands::maintain::interrupted("maintain"),
            Err(error) => Err(error.into()),
        },
    };
    match result {
        Ok(completion) => {
            let exit_code = i32::from(completion.exit_code());
            if let Err(error) = commands::maintain::render(cli, args, &completion, printer) {
                return handle_error(printer, error);
            }
            exit_code
        }
        Err(error) => handle_error(printer, error),
    }
}

/// Dispatches `aos token` after resolving the daemon control socket path.
async fn dispatch_token(args: &TokenArgs, printer: &Printer) -> Result<()> {
    let socket_path =
        commands::token::resolve_socket_path(args.socket.as_deref(), args.config.as_deref())?;
    commands::token::run(printer, &args.command, &socket_path).await
}

/// Dispatches `aos language-server` through `aos-package-docs-lsp`.
async fn dispatch_language_server(
    system: bool,
    documents: &[std::path::PathBuf],
    printer: &Printer,
) -> Result<()> {
    let package_command = aos_package_manager::PackageCommand::Docs {
        command: aos_package_manager::DocumentationCommand::Lsp {
            system,
            documents: documents.to_vec(),
        },
    };
    aos_package_docs_lsp::run_package_command(&package_command, printer).await
}

/// Dispatches `aos doc` across repository, runtime, package, and Hub documentation surfaces.
async fn dispatch_doc(cli: &Cli, command: &DocCmd, printer: &Printer) -> Result<()> {
    match command {
        DocCmd::Repo {
            source,
            path,
            search,
            list,
            rebuild,
        } => {
            let nix = NixRunner::new(cli.verbose, cli.quiet)?;
            aos_nix_docs::run(&nix, printer, source, path, search, list, *rebuild).await
        }
        DocCmd::Runtime {
            path,
            format,
            output,
        } => commands::runtime_docs::run(path, *format, output.as_deref(), printer),
        DocCmd::Package { .. } | DocCmd::Hub { .. } => run_package_or_hub_doc(cli, printer).await,
    }
}

/// Dispatches `aos gc` across remote cache views and local Nix store targets.
async fn dispatch_gc(cli: &Cli, command: &GcCmd, printer: &Printer) -> Result<()> {
    match command {
        GcCmd::Remote {
            remote,
            view,
            token,
            collect,
            dry_run,
            max_size,
        } => {
            commands::gc::run_remote(
                printer,
                remote,
                view,
                token.as_deref(),
                *collect,
                *dry_run,
                max_size.as_deref(),
            )
            .await
        }
        GcCmd::Host { .. } | GcCmd::Generations | GcCmd::View { .. } => {
            let nix = NixRunner::new(cli.verbose, cli.quiet)?;
            commands::gc::run_local(&nix, printer, command).await
        }
    }
}

/// Dispatches repository commands backed by a local Nix checkout and [`NixRunner`].
async fn dispatch_nix_command(cli: &Cli, printer: &Printer) -> Result<()> {
    let nix = || NixRunner::new(cli.verbose, cli.quiet);

    match &cli.command {
        Commands::Build {
            package,
            all,
            target,
            remote,
            view,
            token,
        } => {
            let nix = nix()?;
            if let Some(url) = remote {
                commands::build::run_remote(
                    &nix,
                    printer,
                    package.as_deref(),
                    target.as_deref(),
                    url,
                    view,
                    token.as_deref(),
                )
                .await
            } else {
                commands::build::run(&nix, printer, package.as_deref(), *all, target.as_deref())
            }
        }
        Commands::Show { package } => {
            let nix = nix()?;
            if let Some(package) = package {
                commands::show::run(&nix, printer, package)
            } else {
                commands::show::run_repo_summary(&nix, printer)
            }
        }
        Commands::Graph { package, dot } => commands::graph::run(&nix()?, printer, package, *dot),
        Commands::Lint { package } => commands::lint::run(&nix()?, printer, package.as_deref()),
        Commands::Test { command, jobs } => commands::test::run(&nix()?, printer, command, *jobs),
        Commands::Repl => commands::repl::run(&nix()?, printer),
        Commands::WhyDepends {
            package,
            dependency,
        } => commands::why_depends::run(&nix()?, printer, package, dependency),
        Commands::Profile { command } => commands::profile::run(&nix()?, printer, command),
        Commands::Prefetch {
            package,
            all,
            update,
            jobs,
            connect_timeout,
            min_speed,
        } => {
            // Validate prefetch arguments before requiring a local repository checkout.
            commands::prefetch::validate_args(package, *all, *jobs)?;
            let nix = nix()?;
            commands::prefetch::run(
                &nix,
                printer,
                &commands::prefetch::PrefetchRequest {
                    packages: package,
                    all: *all,
                    update: *update,
                    jobs: *jobs,
                    connect_timeout: *connect_timeout,
                    min_speed: *min_speed,
                },
            )
            .await
        }
        _ => bail!("internal error: non-Nix command routed to Nix dispatcher"),
    }
}

/// Dispatches `aos doc package` and `aos doc hub` through `aos-package-docs-lsp`.
async fn run_package_or_hub_doc(cli: &Cli, printer: &Printer) -> Result<()> {
    let mut command = cli
        .command
        .documentation_command()
        .map_err(|err| CliError::invalid_argument(format!("{err:#}")))?
        .ok_or_else(|| {
            CliError::invalid_argument("missing package or Hub documentation selector")
        })?;
    if let aos_package_manager::DocumentationCommand::Search {
        hub: Some(_),
        ref mut token,
        ..
    } = command
    {
        *token = commands::auth::resolve_hub_token(token.as_deref());
    }
    let package_command = aos_package_manager::PackageCommand::Docs { command };
    aos_package_docs_lsp::run_package_command(&package_command, printer).await
}

/// Dispatches canonical releases independently of package maintenance state.
async fn run_release(
    cli: &Cli,
    command: &crate::cli::ReleaseCommand,
    printer: &Printer,
) -> Result<()> {
    validate_release_options(cli)?;
    validate_container_runtime(&cli.command)?;
    if commands::release::requires_nix(command) {
        let nix = NixRunner::new(cli.verbose, cli.quiet)?;
        commands::release::run_with_nix(command, &nix, printer).await
    } else {
        commands::release::run_offline(command, printer).await
    }
}

/// Rejects campaign-specific controls before a release reads state or initializes Nix.
fn validate_release_options(cli: &Cli) -> Result<()> {
    let Commands::Maintain(args) = &cli.command else {
        return Ok(());
    };
    if args.jsonl {
        bail!(
            "release commands do not use maintenance --jsonl; use aos --json maintain release for release JSON output"
        );
    }
    if args.state_dir.is_some() {
        bail!(
            "release commands do not use maintenance --state-dir; select release state with --work"
        );
    }
    Ok(())
}

/// Resolves accessibility and machine-output modes before constructing a printer.
fn maintenance_output_policy(cli: &Cli) -> (ProgressChoice, ColorChoice) {
    let Commands::Maintain(args) = &cli.command else {
        return (cli.progress, cli.color);
    };

    if cli.json || args.jsonl {
        return (ProgressChoice::Off, ColorChoice::Never);
    }
    if args.screen_reader || std::env::var("TERM").is_ok_and(|term| term == "dumb") {
        let progress = match cli.progress {
            ProgressChoice::Off => ProgressChoice::Off,
            _ => ProgressChoice::Plain,
        };
        return (progress, ColorChoice::Never);
    }

    (cli.progress, cli.color)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PackageSurface {
    Public,
    RuntimeInternal,
}

impl PackageSurface {
    const fn program_name(self) -> &'static str {
        match self {
            Self::Public => "apm",
            Self::RuntimeInternal => "aos-package-runtime",
        }
    }

    const fn rejected_label(self) -> &'static str {
        match self {
            Self::Public => "internal package runtime command",
            Self::RuntimeInternal => "public package-consumer command",
        }
    }

    const fn expects_internal(self) -> bool {
        matches!(self, Self::RuntimeInternal)
    }
}

/// Initializes process logging and terminal printing for one CLI invocation.
struct CliSession {
    printer: Printer,
}

impl CliSession {
    fn init(
        verbose: u8,
        quiet: bool,
        log_json: bool,
        printer_json: bool,
        progress: ProgressChoice,
        color: ColorChoice,
        daemon_default: bool,
    ) -> Self {
        crate::logging::try_init(crate::logging::LogConfig::for_cli(
            verbose,
            quiet,
            log_json,
            color,
            daemon_default,
        ));
        Self {
            printer: printer(verbose, quiet, printer_json, progress, color),
        }
    }

    fn printer(&self) -> &Printer {
        &self.printer
    }

    fn exit(self, result: Result<()>) -> ! {
        exit_with_result(result, &self.printer)
    }
}

/// Parses and runs the `apm` package-consumer CLI.
pub async fn apm_main() {
    run_package_surface(PackageSurface::Public).await;
}

/// Parses and runs the private on-host package lifecycle helper.
pub async fn package_runtime_main() {
    run_package_surface(PackageSurface::RuntimeInternal).await;
}

/// Shared startup, boundary enforcement, and dispatch for `apm` and `aos-package-runtime`.
async fn run_package_surface(surface: PackageSurface) {
    install_panic_hook(surface.program_name());
    let mut args = std::env::args_os().collect::<Vec<_>>();
    if surface.expects_internal()
        && let Some(program) = args.first_mut()
    {
        *program = OsString::from("apm");
    }
    if selected_package_surface(&args)
        .is_some_and(|internal| internal != surface.expects_internal())
    {
        exit_surface_error(surface.program_name(), surface.rejected_label());
    }

    let cli = ApmCli::parse_from(args);
    if cli.command.is_runtime_internal() != surface.expects_internal() {
        exit_surface_error(surface.program_name(), surface.rejected_label());
    }
    let command = match &cli.command {
        ApmCommand::Completions { shell } if !surface.expects_internal() => {
            commands::completions::apm_completions(*shell);
            return;
        }
        ApmCommand::Completions { .. } => {
            exit_surface_error(surface.program_name(), surface.rejected_label());
        }
        ApmCommand::Package(command) => command,
    };

    let session = CliSession::init(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.json,
        cli.progress,
        cli.color,
        false,
    );
    let result = if let Some(result) =
        aos_package_docs_lsp::try_run_package_command(command, session.printer()).await
    {
        result
    } else {
        aos_image_rollout::run_package_command(command, cli.dry_run, cli.yes, session.printer())
            .await
    };
    session.exit(result);
}

/// Runs authenticated host metadata adoption or initrd receipt handoff.
///
/// Both the standalone boot binary and its installed shared executable use
/// this entry point. It reports boot errors on stderr and exits with status 1;
/// the boot command retains its own argument parser and source checks.
pub fn boot_configuration_main() {
    if let Err(error) = aos_image_rollout::boot_configuration::run_from_process() {
        eprintln!("aos-boot-configuration: {error:#}");
        process::exit(1);
    }
}

// Clap handles --help before it constructs a typed command. Inspect the same
// command metadata first so help cannot cross the public/runtime boundary.
fn selected_package_surface(args: &[OsString]) -> Option<bool> {
    let mut command = ApmCli::command()
        .ignore_errors(true)
        .disable_help_flag(true)
        .disable_version_flag(true);
    let matches = command
        .try_get_matches_from_mut(args.iter().cloned())
        .ok()?;
    let selected = matches.subcommand_name()?;

    command
        .get_subcommands()
        .find(|subcommand| subcommand.get_name() == selected)
        .map(clap::Command::is_hide_set)
}

/// Parses and runs the `apr` registry-authoring CLI.
pub async fn apr_main() {
    install_panic_hook("apr");
    let cli = AprCli::parse();
    let command = match &cli.command {
        AprCommand::Completions { shell } => {
            commands::completions::apr_completions(*shell);
            return;
        }
        AprCommand::Registry(command) => command,
    };
    let session = CliSession::init(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.json,
        cli.progress,
        cli.color,
        false,
    );
    let result = run_apr(command, cli.system, cli.dry_run, session.printer()).await;
    session.exit(result);
}

/// Dispatches an `apr` registry workspace or authoring command after applying
/// the shared container/read-only runtime boundary checks.
async fn run_apr(
    command: &aos_registry_authoring::RegistryCommand,
    system: bool,
    dry_run: bool,
    printer: &Printer,
) -> anyhow::Result<()> {
    let read_only = aos_registry_authoring::is_read_only(command);
    aos_package_manager::runtime_boundary::validate_read_only_environment(read_only)?;
    aos_package_manager::prepare_container_environment()?;
    aos_package_manager::runtime_boundary::validate_read_only_runtime(read_only)?;
    if system {
        aos_package_manager::environment::RuntimeRequirement::AosRoot.validate()?;
    }
    let scope = aos_package_manager::runtime_boundary::profile_scope(system);
    let config = aos_registry_client::config::ApmConfig::load(scope)?;
    let _dry_run_guard = dry_run.then(aos_registry_client::dry_run::ScopedDryRun::enter);

    aos_registry_authoring::run(&config, command, dry_run, printer).await
}

/// Installs a concise process panic hook for a public CLI name.
fn install_panic_hook(program: &'static str) {
    // Set up a human-friendly panic handler that suppresses the default
    // backtrace noise and instead prints a short, actionable message.
    std::panic::set_hook(Box::new(move |info| {
        let message = if let Some(msg) = info.payload().downcast_ref::<&str>() {
            (*msg).to_string()
        } else if let Some(msg) = info.payload().downcast_ref::<String>() {
            msg.clone()
        } else {
            "unexpected internal error".to_string()
        };

        let location = info
            .location()
            .map(|loc| format!(" ({}:{})", loc.file(), loc.line()))
            .unwrap_or_default();

        eprintln!("{program}: internal error: {message}{location}");
        eprintln!("This is a bug. Please report it.");
    }));
}

/// Reports a command-surface violation with clap's user-error exit status.
fn exit_surface_error(program: &str, rejected: &str) -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "error: {program} does not accept {rejected}"
    );
    process::exit(2);
}

/// Maps a command result to its process exit status, printing errors via `printer`.
fn exit_code_for_result(result: Result<()>, printer: &Printer) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => handle_error(printer, err),
    }
}

/// Terminates with the exit status represented by a command result.
fn exit_with_result(result: Result<()>, printer: &Printer) -> ! {
    process::exit(exit_code_for_result(result, printer));
}

/// Constructs a printer and applies the shared color/progress policy.
fn printer(
    verbose: u8,
    quiet: bool,
    json: bool,
    progress: ProgressChoice,
    color: ColorChoice,
) -> Printer {
    match color {
        ColorChoice::Auto if std::env::var_os("NO_COLOR").is_some() => {
            console::set_colors_enabled_stderr(false);
        }
        ColorChoice::Auto => {}
        ColorChoice::Always => console::set_colors_enabled_stderr(true),
        ColorChoice::Never => console::set_colors_enabled_stderr(false),
    }
    let progress_mode = match progress {
        ProgressChoice::Auto => ProgressMode::Auto,
        ProgressChoice::Tty => ProgressMode::Tty,
        ProgressChoice::Plain => ProgressMode::Plain,
        ProgressChoice::Off => ProgressMode::Off,
    };

    Printer::new(verbose, quiet, json).with_progress_mode(progress_mode)
}

/// Rejects entrypoints that necessarily operate on host boot or device state.
///
/// Package-manager and registry-authoring paths are guarded within
/// `aos-package-manager`, where their complete command shapes are available. This
/// top-level guard owns the repository CLI: the QEMU lifecycle and boot
/// metadata agent are rejected, while portable builds, signed image downloads,
/// and container publication remain available.
fn validate_container_runtime(command: &Commands) -> Result<()> {
    let runtime = std::env::var_os("AOS_RUNTIME");
    validate_runtime(command, runtime.as_deref())?;

    // The independent apm/apr processes synchronize inside `aos-package-manager`.
    // Every admitted repository command waits here so `docker exec aos ...`
    // cannot race PID-1 setup.
    if runtime.as_deref() == Some(OsStr::new("container")) {
        aos_package_manager::container_init_sync::synchronize()?;
    }

    Ok(())
}

/// Applies the runtime boundary using an explicit value so tests do not mutate
/// the process environment.
fn validate_runtime(command: &Commands, runtime: Option<&OsStr>) -> Result<()> {
    if runtime == Some(OsStr::new("container")) && matches!(command, Commands::Vm { .. }) {
        bail!(
            "this command requires host boot, virtualization, or device access unavailable in an AOS container; run it on an AOS machine or VM"
        );
    }

    Ok(())
}

/// Maps an `anyhow::Error` to an appropriate exit code while printing a
/// user-facing message.
fn handle_error(printer: &Printer, err: anyhow::Error) -> i32 {
    // Commands that already emitted a checked JSON report on stdout return
    // AlreadyReported or CompatibilityFailure so we never append a second JSON
    // object.
    if let Some(CliError::AlreadyReported { exit_code }) = err.downcast_ref::<CliError>() {
        return *exit_code;
    }
    if err
        .downcast_ref::<commands::ability::CompatibilityFailure>()
        .is_some()
    {
        return 1;
    }
    let code = crate::error::exit_code(&err);
    let message = err
        .downcast_ref::<aos_registry_client::sync::RegistryVerificationError>()
        .map(aos_package_manager::update::verification_message)
        .unwrap_or_else(|| format!("{err:#}"));
    printer.error(&message);
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("test command line should parse")
    }

    #[test]
    fn release_rejects_campaign_controls_before_state_access() {
        for (option, value, guidance) in [
            ("--jsonl", None, "--json"),
            ("--state-dir", Some("/missing/campaign"), "--work"),
        ] {
            let mut args = vec!["aos", "maintain", option];
            if let Some(value) = value {
                args.push(value);
            }
            args.extend(["release", "status"]);
            let cli = parse(&args);
            let error =
                validate_release_options(&cli).expect_err("campaign controls must be rejected");
            assert!(error.to_string().contains(guidance));
        }
        let cli = parse(&[
            "aos",
            "--json",
            "maintain",
            "release",
            "status",
            "--work",
            "release-work",
        ]);
        assert!(validate_release_options(&cli).is_ok());
    }

    #[test]
    fn native_deployment_commands_use_the_private_runtime_surface() {
        for command in ["apply-deployment", "verify-deployment"] {
            let cli = ApmCli::try_parse_from([
                "apm",
                command,
                "--input",
                "/nix/store/00000000000000000000000000000000-transaction",
                "--state-directory",
                "/var/lib/aos/deployment",
                "--profile",
                "/var/lib/profiles/system",
                "--nix-store",
                "/nix/store/00000000000000000000000000000000-nix/bin/nix-store",
                "--admission",
                "/nix/store/00000000000000000000000000000000-admission.json",
                "--admission-sha256",
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ])
            .expect("native deployment command should parse");

            assert!(cli.command.is_runtime_internal());
        }
    }

    #[test]
    fn native_committed_state_commands_preserve_exact_profile_selection() {
        let current = ApmCli::try_parse_from([
            "apm",
            "deployment-current",
            "--profile",
            "/var/lib/profiles/system",
            "--committed-during-recovery",
        ])
        .expect("native committed-state command should parse");
        let result = ApmCli::try_parse_from([
            "apm",
            "deployment-result",
            "--profile",
            "/var/lib/profiles/system",
            "--generation",
            "7",
            "--effect",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .expect("native retained-result command should parse");

        let retained = ApmCli::try_parse_from([
            "apm",
            "deployment-retained-effects",
            "--profile",
            "/var/lib/profiles/system",
        ])
        .expect("native retained authority command should parse");

        assert!(retained.command.is_runtime_internal());
        assert!(current.command.is_runtime_internal());
        assert!(matches!(
            result.command,
            ApmCommand::Package(ref command)
                if matches!(
                    command.as_ref(),
                    aos_package_manager::PackageCommand::DeploymentResult { generation: 7, .. }
                )
        ));
        assert!(
            ApmCli::try_parse_from([
                "apm",
                "deployment-result",
                "--profile",
                "/var/lib/profiles/system",
            ])
            .is_err()
        );
    }

    #[test]
    fn container_rejects_vm_entrypoints() {
        let cli = parse(&["aos", "vm", "run", "aos.qcow2"]);
        let error = validate_runtime(&cli.command, Some(OsStr::new("container")))
            .expect_err("host command should be rejected");

        assert_eq!(
            error.to_string(),
            "this command requires host boot, virtualization, or device access unavailable in an AOS container; run it on an AOS machine or VM"
        );
    }

    #[test]
    fn container_allows_image_downloads_and_repository_builds() {
        for args in [
            ["aos", "image", "list", "--registry", "core"].as_slice(),
            ["aos", "build", "bash"].as_slice(),
            ["aos", "show", "bash"].as_slice(),
        ] {
            let cli = parse(args);
            assert!(
                validate_runtime(&cli.command, Some(OsStr::new("container"))).is_ok(),
                "portable command should remain available: {args:?}"
            );
        }
    }

    #[test]
    fn non_container_runtime_preserves_host_command_admission() {
        let cli = parse(&["aos", "vm", "run", "aos.qcow2"]);

        assert!(validate_runtime(&cli.command, None).is_ok());
        assert!(validate_runtime(&cli.command, Some(OsStr::new("Container"))).is_ok());
    }
}
