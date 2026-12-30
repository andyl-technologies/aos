//! Process entry points shared by the AOS command-line programs.

mod aos;
#[cfg(test)]
mod tests;

use std::process;
use std::{ffi::OsStr, ffi::OsString, io::Write};

use anyhow::{Result, bail};
use clap::{CommandFactory, Parser};

use crate::cli::{ApmCli, ApmCommand, AprCli, AprCommand, ColorChoice, Commands, ProgressChoice};
use crate::commands;
use crate::error::CliError;
use aos_cli_ui::output::{Printer, ProgressMode};

pub use aos::aos_main;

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

/// Runs the retained provisioning-input configuration evaluator helper.
pub async fn provisioning_configuration_evaluator_main() {
    if let Err(error) =
        aos_package_manager::config_eval::provisioning_evaluator_provider::run_from_process().await
    {
        eprintln!("aos-provisioning-configuration-evaluator: {error:#}");
        process::exit(1);
    }
}

/// Runs the package-owned A/B image rollout boot finalizer.
pub fn image_rollout_boot_main() {
    if let Err(error) = aos_image_rollout::sysroot::run_image_rollout_boot_commit() {
        eprintln!("aos-image-rollout-boot: {error:#}");
        process::exit(1);
    }
}

/// Runs the package-owned command-handler entry point for A/B image rollout effects.
pub fn image_rollout_provider_main() {
    if let Err(error) = aos_image_rollout::sysroot::run_image_rollout_provider() {
        eprintln!("aos-image-rollout-provider: {error:#}");
        process::exit(1);
    }
}

/// Runs the package-owned qualification-observer entry point for A/B image rollout effects.
pub fn image_rollout_observer_main() {
    if let Err(error) = aos_image_rollout::sysroot::run_image_rollout_observer() {
        eprintln!("aos-image-rollout-observer: {error:#}");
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
