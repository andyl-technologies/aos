//! Thin CLI adapter forwarding `aos maintain` invocations to
//! [`aos_maintain_engine`].

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_maintain_engine::options as engine;
use aos_package_maintenance::presentation::CommandCompletion;

use crate::cli::{Cli, ColorChoice, MaintainArgs, MaintainCommand, ProgressChoice};

/// Dispatches one recognized maintenance command to a typed completion.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// presentation contract or when a release command is misrouted.
pub async fn run(cli: &Cli, args: &MaintainArgs, printer: &Printer) -> Result<CommandCompletion> {
    let engine_cli = to_engine_cli(cli);
    let engine_args = to_engine_args(args)?;
    aos_maintain_engine::run_default(&engine_cli, &engine_args, printer).await
}

/// Renders one typed maintenance command completion to standard output/error.
///
/// # Errors
///
/// Returns an error when serializing or writing the output fails.
pub fn render(
    cli: &Cli,
    args: &MaintainArgs,
    completion: &CommandCompletion,
    printer: &Printer,
) -> Result<()> {
    let engine_cli = to_engine_cli(cli);
    let engine_args = to_engine_args(args)?;
    aos_maintain_engine::render(&engine_cli, &engine_args, completion, printer)
}

/// Constructs the typed completion emitted after an interactive interruption.
///
/// # Errors
///
/// Returns an error only when constructing the presentation contract fails.
pub fn interrupted(command: &str) -> Result<CommandCompletion> {
    aos_maintain_engine::interrupted(command)
}

fn to_engine_cli(cli: &Cli) -> engine::Cli {
    engine::Cli {
        json: cli.json,
        verbose: cli.verbose,
        quiet: cli.quiet,
        color: match cli.color {
            ColorChoice::Auto => engine::ColorChoice::Auto,
            ColorChoice::Always => engine::ColorChoice::Always,
            ColorChoice::Never => engine::ColorChoice::Never,
        },
        progress: match cli.progress {
            ProgressChoice::Auto => engine::ProgressChoice::Auto,
            ProgressChoice::Tty => engine::ProgressChoice::Tty,
            ProgressChoice::Plain => engine::ProgressChoice::Plain,
            ProgressChoice::Off => engine::ProgressChoice::Off,
        },
    }
}

fn to_engine_args(args: &MaintainArgs) -> Result<engine::MaintainArgs> {
    let command = match &args.command {
        None => None,
        Some(MaintainCommand::Release { .. }) => {
            anyhow::bail!("release commands must use the independent release dispatcher");
        }
        Some(MaintainCommand::Package(command)) => Some((**command).clone()),
    };
    Ok(engine::MaintainArgs {
        command,
        jsonl: args.jsonl,
        screen_reader: args.screen_reader,
        state_dir: args.state_dir.clone(),
        branch_prefix: args.branch_prefix.clone(),
    })
}

#[cfg(test)]
mod tests {
    use aos_cli_ui::output::Printer;
    use aos_package_maintenance::presentation::CommandDisposition;
    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Commands};

    #[tokio::test]
    async fn accepts_both_machine_formats_for_typed_invocation_diagnostics() {
        let cli = Cli::try_parse_from(["aos", "maintain", "--json", "--jsonl"])
            .expect("recognized maintenance invocations must reach typed diagnostics");
        let Commands::Maintain(args) = &cli.command else {
            panic!("expected maintain command");
        };
        let printer = Printer::new(0, false, true);
        let completion = run(&cli, args, &printer)
            .await
            .expect("output-mode conflict should produce a valid completion");

        assert_eq!(
            completion.result.disposition,
            CommandDisposition::InvalidInvocation
        );
        assert_eq!(completion.exit_code(), 2);
    }
}
