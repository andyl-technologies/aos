//! Process entry points shared by the AOS command-line programs.

use std::process;
use std::{ffi::OsStr, ffi::OsString, io::Write};

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser};

use crate::cli::{
    AbilityCommand, ApmCli, ApmCommand, AprCli, AprCommand, Cli, ColorChoice, Commands, DocCmd,
    GcCmd, MaintainCommand, ProgressChoice,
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
    crate::logging::try_init(crate::logging::LogConfig::for_cli(
        cli.verbose,
        cli.quiet,
        cli.json,
        color,
        daemon_default,
    ));
    // Replay reserves stdout for exact transaction bytes, including on error.
    // Keep diagnostics on stderr even when global JSON output was requested.
    let native_replay = matches!(
        &cli.command,
        Commands::Ability { command } if matches!(command.as_ref(), AbilityCommand::Evaluate(_))
    );
    let printer = printer(
        cli.verbose,
        cli.quiet,
        cli.json && !native_replay,
        progress,
        color,
    );
    if let Commands::Sandbox { args } = &cli.command {
        let mut forwarded = args.clone();
        if cli.json && !forwarded.iter().any(|a| a == "--json") {
            forwarded.push("--json".to_string());
        }
        let code = aos_sandbox::cli_app::run_cli_with_name("aos sandbox", &forwarded);
        process::exit(code);
    }
    if let Commands::Terrane { args } = &cli.command {
        let mut forwarded = args.clone();
        if cli.json && !forwarded.iter().any(|a| a == "--json") {
            forwarded.push("--json".to_string());
        }
        let status = process::Command::new("terrane").args(&forwarded).status();
        match status {
            Ok(st) => process::exit(st.code().unwrap_or(1)),
            Err(err) => {
                eprintln!("aos terrane: failed to execute `terrane`: {err}");
                process::exit(127);
            }
        }
    }
    if let Commands::Maintain(args) = &cli.command {
        if let Some(MaintainCommand::Release { command }) = &args.command {
            let result = tokio::select! {
                result = run_release(&cli, command, &printer) => result,
                signal = tokio::signal::ctrl_c() => match signal {
                    Ok(()) => Err(CliError::Interrupted {
                        message: "release interrupted; retained outputs can be resumed".to_string(),
                    }
                    .into()),
                    Err(error) => Err(error.into()),
                },
            };
            exit_with_result(result, &printer);
        }
        let result = tokio::select! {
            result = commands::maintain::run(&cli, args, &printer) => result,
            signal = tokio::signal::ctrl_c() => match signal {
                Ok(()) => commands::maintain::interrupted("maintain"),
                Err(error) => Err(error.into()),
            },
        };
        let exit_code = match result {
            Ok(completion) => {
                let exit_code = i32::from(completion.exit_code());
                if let Err(error) = commands::maintain::render(&cli, args, &completion, &printer) {
                    exit_with_result(Err(error), &printer);
                }
                exit_code
            }
            Err(error) => handle_error(&printer, error),
        };
        process::exit(exit_code);
    }
    exit_with_result(run(&cli, &printer).await, &printer);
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

/// Parses and runs the `apm` package-consumer CLI.
pub async fn apm_main() {
    install_panic_hook("apm");
    let args = std::env::args_os().collect::<Vec<_>>();
    if matches!(selected_package_surface(&args), Some(true)) {
        exit_surface_error("apm", "internal package runtime command");
    }

    let cli = ApmCli::parse_from(args);
    if cli.command.is_runtime_internal() {
        exit_surface_error("apm", "internal package runtime command");
    }
    if let ApmCommand::Completions { shell } = &cli.command {
        commands::completions::apm_completions(*shell);
        return;
    }
    let ApmCommand::Package(command) = &cli.command else {
        unreachable!();
    };
    crate::logging::try_init(crate::logging::LogConfig::for_cli(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.color,
        false,
    ));
    let printer = printer(cli.verbose, cli.quiet, cli.json, cli.progress, cli.color);
    let result = if let Some(result) =
        aos_package_docs_lsp::try_run_package_command(command, &printer).await
    {
        result
    } else {
        aos_image_rollout::run_package_command(command, cli.dry_run, cli.yes, &printer).await
    };
    exit_with_result(result, &printer);
}

/// Parses and runs the private on-host package lifecycle helper.
pub async fn package_runtime_main() {
    install_panic_hook("aos-package-runtime");
    let mut args = std::env::args_os().collect::<Vec<_>>();
    if let Some(program) = args.first_mut() {
        *program = OsString::from("apm");
    }
    if matches!(selected_package_surface(&args), Some(false)) {
        exit_surface_error("aos-package-runtime", "public package-consumer command");
    }

    let cli = ApmCli::parse_from(args);
    if !cli.command.is_runtime_internal() {
        exit_surface_error("aos-package-runtime", "public package-consumer command");
    }
    let ApmCommand::Package(command) = &cli.command else {
        exit_surface_error("aos-package-runtime", "public package-consumer command");
    };
    crate::logging::try_init(crate::logging::LogConfig::for_cli(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.color,
        false,
    ));
    let printer = printer(cli.verbose, cli.quiet, cli.json, cli.progress, cli.color);
    let result = if let Some(result) =
        aos_package_docs_lsp::try_run_package_command(command, &printer).await
    {
        result
    } else {
        aos_image_rollout::run_package_command(command, cli.dry_run, cli.yes, &printer).await
    };
    exit_with_result(result, &printer);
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
    if let AprCommand::Completions { shell } = &cli.command {
        commands::completions::apr_completions(*shell);
        return;
    }
    let AprCommand::Registry(command) = &cli.command else {
        unreachable!();
    };
    crate::logging::try_init(crate::logging::LogConfig::for_cli(
        cli.verbose,
        cli.quiet,
        cli.json,
        cli.color,
        false,
    ));
    let printer = printer(cli.verbose, cli.quiet, cli.json, cli.progress, cli.color);
    exit_with_result(
        run_apr(command, cli.system, cli.dry_run, &printer).await,
        &printer,
    );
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

/// Terminates with the exit status represented by a command result.
fn exit_with_result(result: Result<()>, printer: &Printer) -> ! {
    let exit_code = match result {
        Ok(()) => 0,
        Err(err) => handle_error(printer, err),
    };

    process::exit(exit_code);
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

/// Dispatch the parsed CLI to the matching command implementation.
///
/// Commands that need no Nix installation (`completions`, `serve`, `token`,
/// `package`, `cache`) are handled before the [`NixRunner`] is constructed, so
/// they work even when `nix` is absent or the working directory is not a repo
/// root.
async fn run(cli: &Cli, printer: &Printer) -> Result<()> {
    validate_container_runtime(&cli.command)?;
    // Shell completions can be generated without a Nix installation or
    // project root, so handle them before constructing the NixRunner.
    if let Commands::Completions { shell, command } = &cli.command {
        commands::completions::run(*shell, *command);
        return Ok(());
    }

    // Ability commands do not require a repository-rooted NixRunner. Pure
    // source replay selects its store tool explicitly; inspection needs none.
    if let Commands::Ability { command } = &cli.command {
        return commands::ability::run(command, printer).await;
    }

    // The server command doesn't need NixRunner, handle it before construction.
    if let Commands::Serve { config } = &cli.command {
        return commands::serve::run(printer, config).await;
    }

    // Formatting uses embedded alejandra / cargo fmt and needs no nix-build on PATH.
    if let Commands::Fmt {
        check,
        nix,
        rust,
        all,
        files,
    } = &cli.command
    {
        return commands::fmt::run(printer, *check, *nix, *rust, *all, files);
    }

    // Token management connects to the bootstrap socket -- no NixRunner needed.
    if let Commands::Token(args) = &cli.command {
        let socket_path =
            commands::token::resolve_socket_path(args.socket.as_deref(), args.config.as_deref())?;
        return commands::token::run(printer, &args.command, &socket_path).await;
    }

    // Remote GC talks directly to a build server -- no local repository or Nix needed.
    if let Commands::Gc { command } = &cli.command
        && let GcCmd::Remote {
            remote,
            view,
            token,
            collect,
            dry_run,
            max_size,
        } = command.as_ref()
    {
        return commands::gc::run_remote(
            printer,
            remote,
            view,
            token.as_deref(),
            *collect,
            *dry_run,
            max_size.as_deref(),
        )
        .await;
    }

    if let Commands::LanguageServer { system, documents } = &cli.command {
        let package_command = aos_package_manager::PackageCommand::Docs {
            command: aos_package_manager::DocumentationCommand::Lsp {
                system: *system,
                documents: documents.clone(),
            },
        };
        return aos_package_docs_lsp::run_package_command(&package_command, printer).await;
    }

    if let Some(mut command) = cli
        .command
        .documentation_command()
        .map_err(|err| CliError::invalid_argument(format!("{err:#}")))?
    {
        if let aos_package_manager::DocumentationCommand::Search {
            hub: Some(_),
            ref mut token,
            ..
        } = command
        {
            *token = commands::auth::resolve_hub_token(token.as_deref());
        }
        let package_command = aos_package_manager::PackageCommand::Docs { command };
        return aos_package_docs_lsp::run_package_command(&package_command, printer).await;
    }

    if let Commands::Doc { command } = &cli.command
        && let DocCmd::Runtime {
            path,
            format,
            output,
        } = command.as_ref()
    {
        return commands::runtime_docs::run(path, *format, output.as_deref(), printer);
    }

    // Cache commands use NixCli (classic nix commands), not NixRunner.
    if let Commands::Cache { command } = &cli.command {
        return commands::cache::run(printer, command).await;
    }

    // Hub commands talk to the public API and do not need NixRunner.
    if let Commands::Hub { command } = &cli.command {
        return commands::hub::run(printer, command).await;
    }

    // Signed image discovery and downloads use only the Hub API.
    if let Commands::Image { command } = &cli.command {
        return commands::image::run(command, printer).await;
    }

    // Container transfers and local inspection are daemon-free. The handler
    // constructs Nix lazily only for definition list/show/build operations.
    if let Commands::Container { command } = &cli.command {
        return commands::container::run(command, cli.verbose, printer).await;
    }

    // Local VM runs use downloaded artifacts and host-side QEMU tools.
    if let Commands::Vm { command } = &cli.command {
        return commands::vm::run(command, printer);
    }

    // Validate prefetch arguments before requiring a local repository checkout.
    if let Commands::Prefetch {
        package, all, jobs, ..
    } = &cli.command
    {
        commands::prefetch::validate_args(package, *all, *jobs)?;
    }

    let nix = NixRunner::new(cli.verbose, cli.quiet)?;

    match &cli.command {
        Commands::Build {
            package,
            all,
            target,
            remote,
            view,
            token,
        } => {
            if let Some(url) = remote {
                return commands::build::run_remote(
                    &nix,
                    printer,
                    package.as_deref(),
                    target.as_deref(),
                    url,
                    view,
                    token.as_deref(),
                )
                .await;
            }
            commands::build::run(&nix, printer, package.as_deref(), *all, target.as_deref())
        }
        Commands::Show { package } => {
            if let Some(package) = package {
                commands::show::run(&nix, printer, package)
            } else {
                commands::show::run_repo_summary(&nix, printer)
            }
        }
        Commands::Graph { package, dot } => commands::graph::run(&nix, printer, package, *dot),
        Commands::Lint { package } => commands::lint::run(&nix, printer, package.as_deref()),
        Commands::Test { command, jobs } => commands::test::run(&nix, printer, command, *jobs),
        Commands::Repl => commands::repl::run(&nix, printer),
        Commands::Gc { command } => commands::gc::run_local(&nix, printer, command).await,
        Commands::WhyDepends {
            package,
            dependency,
        } => commands::why_depends::run(&nix, printer, package, dependency),
        Commands::Profile { command } => commands::profile::run(&nix, printer, command),
        Commands::Prefetch {
            package,
            all,
            update,
            jobs,
            connect_timeout,
            min_speed,
        } => {
            commands::prefetch::run(
                &nix,
                printer,
                package,
                *all,
                *update,
                *jobs,
                *connect_timeout,
                *min_speed,
            )
            .await
        }
        Commands::Maintain(_) => unreachable!(),
        Commands::Doc { command } => match command.as_ref() {
            DocCmd::Repo {
                source,
                path,
                search,
                list,
                rebuild,
            } => aos_nix_docs::run(&nix, printer, source, path, search, list, *rebuild).await,
            _ => unreachable!(),
        },
        // These commands are handled in the early-return block above (before
        // NixRunner construction) and will never reach this match arm. The
        // arms exist only to satisfy exhaustiveness checking.
        Commands::Fmt { .. } => unreachable!(),
        Commands::Completions { .. } => unreachable!(),
        Commands::Serve { .. } => unreachable!(),
        Commands::Token { .. } => unreachable!(),
        Commands::Cache { .. } => unreachable!(),
        Commands::Hub { .. } => unreachable!(),
        Commands::Image { .. } => unreachable!(),
        Commands::Container { .. } => unreachable!(),
        Commands::Vm { .. } | Commands::Sandbox { .. } | Commands::Terrane { .. } => {
            unreachable!()
        }
        Commands::LanguageServer { .. } => unreachable!(),
        Commands::Ability { .. } => unreachable!(),
    }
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
