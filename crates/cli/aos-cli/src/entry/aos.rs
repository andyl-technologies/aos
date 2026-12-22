//! Entry point and subcommand dispatch for the `aos` repository CLI.

use std::process;

use anyhow::{Result, bail};
use clap::Parser;

use crate::cli::{
    AbilityCommand, Cli, ColorChoice, Commands, DocCmd, GcCmd, MaintainArgs, MaintainCommand,
    ProgressChoice, TokenArgs,
};
use crate::commands;
use crate::error::CliError;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;

use super::{
    CliSession, exit_code_for_result, handle_error, install_panic_hook, validate_container_runtime,
};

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
        #[cfg(target_os = "linux")]
        Commands::Sandbox { args } => {
            return aos_sandbox::cli_app::run_cli_with_options(
                "aos sandbox",
                args,
                aos_sandbox::cli_app::CliRunOptions { json: cli.json },
            );
        }
        #[cfg(not(target_os = "linux"))]
        Commands::Sandbox { .. } => Err(anyhow::anyhow!("`aos sandbox` requires Linux")),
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
pub(super) fn validate_release_options(cli: &Cli) -> Result<()> {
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
