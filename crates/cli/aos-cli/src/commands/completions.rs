//! `aos completions` and `apm completions` — generate shell completion scripts.
//!
//! Emits a completion script for the requested shell (bash, zsh, fish, ...)
//! and installed command on stdout, derived from its clap command tree.
//! Hidden runtime-internal subcommands are excluded from `apm` completions.
//! Needs no Nix installation or repository root, so it is dispatched before
//! the `NixRunner` is constructed.

use clap::CommandFactory;
use clap_complete::generate;

use crate::cli::{ApmCli, AprCli, Cli, CompletionCommand};

/// Builds the clap [`clap::Command`] for `command`, pruning hidden subcommands
/// from public surfaces so private runtime helpers never leak into shell
/// completions.
pub(crate) fn completion_command(command: CompletionCommand) -> clap::Command {
    let (name, cmd) = match command {
        CompletionCommand::Aos => ("aos", Cli::command()),
        CompletionCommand::Apm => ("apm", ApmCli::command()),
        CompletionCommand::Apr => ("apr", AprCli::command()),
        CompletionCommand::AosSandbox => (
            "aos-sandbox",
            clap::Command::new("aos-sandbox").bin_name("aos-sandbox"),
        ),
    };
    strip_hidden_subcommands(name, cmd)
}

/// Removes hidden top-level subcommands so private runtime entry points
/// cannot appear in generated shell completion scripts.
fn strip_hidden_subcommands(name: &'static str, cmd: clap::Command) -> clap::Command {
    let mut clean = clap::Command::new(name).bin_name(name);
    if let Some(about) = cmd.get_about() {
        clean = clean.about(about.clone());
    }
    for arg in cmd.get_arguments() {
        clean = clean.arg(arg.clone());
    }
    for sub in cmd.get_subcommands() {
        if !sub.is_hide_set() {
            clean = clean.subcommand(sub.clone());
        }
    }
    clean
}

/// Generates a shell completion script for an installed command's parser.
///
/// Writes the script to stdout; users typically redirect it into their
/// shell's completion directory or `eval` it in their profile.
///
/// # Panics
///
/// Panics if the completion generator cannot write to standard output.
pub fn run(shell: clap_complete::Shell, command: CompletionCommand) {
    if matches!(command, CompletionCommand::AosSandbox) {
        let shell_name = match shell {
            clap_complete::Shell::Bash => Some("bash"),
            clap_complete::Shell::Fish => Some("fish"),
            clap_complete::Shell::Zsh => Some("zsh"),
            _ => None,
        };
        if let Some(name) = shell_name
            && let Some(script) = aos_sandbox_core::cli::generate_completions("aos-sandbox", name)
        {
            print!("{script}");
            return;
        }
    }
    let mut cmd = completion_command(command);
    let name = cmd.get_name().to_string();
    generate(shell, &mut cmd, name, &mut std::io::stdout());
}

/// Generates a shell completion script directly from [`ApmCli`], without
/// touching the `aos` repository parser (`Cli`).
///
/// Hidden runtime-internal subcommands are excluded from the generated output.
///
/// # Panics
///
/// Panics if the completion generator cannot write to standard output.
pub fn apm_completions(shell: clap_complete::Shell) {
    let mut cmd = strip_hidden_subcommands("apm", ApmCli::command());
    generate(shell, &mut cmd, "apm", &mut std::io::stdout());
}

/// Generates a shell completion script directly from [`AprCli`], without
/// touching the `aos` repository parser (`Cli`).
///
/// # Panics
///
/// Panics if the completion generator cannot write to standard output.
pub fn apr_completions(shell: clap_complete::Shell) {
    let mut cmd = strip_hidden_subcommands("apr", AprCli::command());
    generate(shell, &mut cmd, "apr", &mut std::io::stdout());
}

#[cfg(test)]
mod tests {
    use super::completion_command;
    use crate::cli::CompletionCommand;

    #[test]
    fn installed_surfaces_generate_their_own_completion_names() {
        for (name, target) in [
            ("aos", CompletionCommand::Aos),
            ("apm", CompletionCommand::Apm),
            ("apr", CompletionCommand::Apr),
        ] {
            let mut command = completion_command(target);
            let mut script = Vec::new();
            clap_complete::generate(clap_complete::Shell::Bash, &mut command, name, &mut script);
            let script = String::from_utf8(script).expect("UTF-8 Bash script");
            assert!(script.contains(&format!("_{name}()")));
            assert!(script.lines().any(|line| {
                line.trim_start()
                    .starts_with(&format!("complete -F _{name} "))
                    && line.ends_with(&format!(" {name}"))
            }));
            if name != "aos" {
                assert!(!script.contains("complete -F _aos "));
            }
        }
    }

    #[test]
    fn apm_completions_include_public_commands_and_exclude_hidden_runtime_commands() {
        let mut command = completion_command(CompletionCommand::Apm);
        let mut script = Vec::new();
        clap_complete::generate(clap_complete::Shell::Bash, &mut command, "apm", &mut script);
        let script = String::from_utf8(script).expect("UTF-8 Bash script");

        assert!(script.contains("install"));
        assert!(script.contains("completions"));
        for private in [
            "apply-deployment",
            "verify-deployment",
            "container-startup",
            "deployment-current",
            "deployment-result",
            "deployment-retained-effects",
        ] {
            assert!(
                !script.contains(private),
                "hidden runtime subcommand {private} must not appear in apm completions"
            );
        }
    }
}
