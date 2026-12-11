//! `aos completions` and `apm completions` — generate shell completion scripts.
//!
//! Emits a completion script for the requested shell (bash, zsh, fish, ...)
//! and installed command on stdout, derived from its clap command tree.
//! Hidden runtime-internal subcommands are excluded from `apm` completions.
//! Needs no Nix installation or repository root, so it is dispatched before
//! the `NixRunner` is constructed.

use std::collections::BTreeMap;

use aos_sandbox_core::cli::{COMMANDS as SANDBOX_COMMANDS, CommandDef, FlagDef};
use clap::{Arg, ArgAction, CommandFactory};
use clap_complete::generate;

use crate::cli::{ApmCli, AprCli, Cli, CompletionCommand};

/// Builds a [`clap::Command`] tree for the local sandbox CLI derived directly
/// from [`aos_sandbox_core::cli::COMMANDS`] so `aos completions` stays in sync
/// with the formal sandbox CLI grammar across every shell.
fn build_sandbox_completion_tree(name: &'static str) -> clap::Command {
    let mut root =
        clap::Command::new(name).about("Create and manage isolated local Linux sandboxes");

    let mut singles: Vec<&'static CommandDef> = Vec::new();
    let mut groups: BTreeMap<&'static str, Vec<&'static CommandDef>> = BTreeMap::new();
    for cmd in SANDBOX_COMMANDS {
        match cmd.words {
            [_single] => singles.push(cmd),
            [group, _sub] => groups.entry(group).or_default().push(cmd),
            _ => {}
        }
    }

    for cmd in singles {
        let mut sub = build_sandbox_leaf(cmd.words[0], cmd);
        match cmd.words[0] {
            "list" => sub = sub.visible_aliases(["ls", "ps"]),
            "remove" => sub = sub.visible_alias("rm"),
            _ => {}
        }
        root = root.subcommand(sub);
    }

    for (group_name, members) in groups {
        let mut group_cmd = clap::Command::new(group_name);
        for cmd in members {
            group_cmd = group_cmd.subcommand(build_sandbox_leaf(cmd.words[1], cmd));
        }
        root = root.subcommand(group_cmd);
    }

    root = root.subcommand(
        clap::Command::new("completions")
            .about("Generate shell completion scripts")
            .arg(
                Arg::new("shell")
                    .value_parser(["bash", "fish", "zsh"])
                    .required(true),
            ),
    );

    root
}

fn build_sandbox_leaf(name: &'static str, def: &'static CommandDef) -> clap::Command {
    let mut cmd = clap::Command::new(name);
    for &(field, kind) in def.args {
        cmd = cmd.arg(
            Arg::new(field)
                .value_name(kind.placeholder())
                .help(kind.description())
                .required(true),
        );
    }
    for &(field, kind) in def.optional_args {
        cmd = cmd.arg(
            Arg::new(field)
                .value_name(kind.placeholder())
                .help(kind.description()),
        );
    }
    for flag in def.flags {
        cmd = cmd.arg(build_sandbox_flag(flag));
    }
    if def.rest {
        cmd = cmd.arg(Arg::new("command").num_args(0..).trailing_var_arg(true));
    }
    cmd
}

fn build_sandbox_flag(flag: &'static FlagDef) -> Arg {
    let arg = Arg::new(flag.long).long(flag.long);
    match flag.value {
        Some(kind) => arg
            .value_name(kind.placeholder())
            .help(kind.description())
            .action(if flag.many {
                ArgAction::Append
            } else {
                ArgAction::Set
            }),
        None => arg.action(ArgAction::SetTrue),
    }
}

/// Builds the clap [`clap::Command`] for `command`, pruning hidden subcommands
/// from public surfaces so private runtime helpers never leak into shell
/// completions, and expanding `aos sandbox` with the formal sandbox command
/// tree.
pub(crate) fn completion_command(command: CompletionCommand) -> clap::Command {
    let (name, cmd) = match command {
        CompletionCommand::Aos => ("aos", Cli::command()),
        CompletionCommand::Apm => ("apm", ApmCli::command()),
        CompletionCommand::Apr => ("apr", AprCli::command()),
        CompletionCommand::AosSandbox => {
            return build_sandbox_completion_tree("aos-sandbox").bin_name("aos-sandbox");
        }
    };
    strip_hidden_subcommands(name, cmd, matches!(command, CompletionCommand::Aos))
}

/// Removes hidden top-level subcommands so private runtime entry points
/// cannot appear in generated shell completion scripts.
fn strip_hidden_subcommands(
    name: &'static str,
    cmd: clap::Command,
    expand_sandbox: bool,
) -> clap::Command {
    let mut clean = clap::Command::new(name).bin_name(name);
    if let Some(about) = cmd.get_about() {
        clean = clean.about(about.clone());
    }
    for arg in cmd.get_arguments() {
        clean = clean.arg(arg.clone());
    }
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        if expand_sandbox && sub.get_name() == "sandbox" {
            clean = clean.subcommand(build_sandbox_completion_tree("sandbox"));
        } else {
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
    let mut cmd = strip_hidden_subcommands("apm", ApmCli::command(), false);
    generate(shell, &mut cmd, "apm", &mut std::io::stdout());
}

/// Generates a shell completion script directly from [`AprCli`], without
/// touching the `aos` repository parser (`Cli`).
///
/// # Panics
///
/// Panics if the completion generator cannot write to standard output.
pub fn apr_completions(shell: clap_complete::Shell) {
    let mut cmd = strip_hidden_subcommands("apr", AprCli::command(), false);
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

    #[test]
    fn aos_completions_embed_sandbox_subcommands_and_flags() {
        let mut command = completion_command(CompletionCommand::Aos);
        let mut script = Vec::new();
        clap_complete::generate(clap_complete::Shell::Bash, &mut command, "aos", &mut script);
        let script = String::from_utf8(script).expect("UTF-8 Bash script");

        for expected in [
            "aos__subcmd__sandbox__subcmd__create",
            "aos__subcmd__sandbox__subcmd__config__subcmd__sync",
            "aos__subcmd__sandbox__subcmd__snapshot__subcmd__publish",
            "aos__subcmd__sandbox__subcmd__store__subcmd__install",
            "--from-terrane",
            "--image",
            "--dry-run",
        ] {
            assert!(
                script.contains(expected),
                "aos bash completions should include `{expected}`"
            );
        }

        // Also verify Fish and Zsh generation succeed without panicking.
        for (shell, flag_token) in [
            (clap_complete::Shell::Fish, "-l from-terrane"),
            (clap_complete::Shell::Zsh, "--from-terrane"),
        ] {
            let mut cmd = completion_command(CompletionCommand::Aos);
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut cmd, "aos", &mut buf);
            let out = String::from_utf8(buf).expect("UTF-8 completion script");
            assert!(out.contains("sandbox"));
            assert!(out.contains(flag_token));
        }
    }
}
