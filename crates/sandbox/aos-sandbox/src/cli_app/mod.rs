//! Unprivileged `aos-sandbox` CLI client.
//!
//! Parses command lines using [`aos_sandbox_core::cli::parse`], resolves
//! sandbox names via `list` + [`aos_sandbox_core::cli::pick`], communicates
//! strictly over `/run/aos-sandbox/daemon.sock`, handles PTY / pipe I/O and
//! port forwarding in-process, and exits with the exact codes specified by
//! `Sandbox.Wire.Result.exitCode` and `Sandbox.Init.exitStatus`.
//!
//! # Module layout
//!
//! - [`rpc`]: daemon Unix-socket client, wire-status reporting, freeze/thaw
//!   bracketing, and flag helpers.
//! - [`spec_builder`]: sandbox specification construction, profile/spec
//!   overlays, and `--config` module loading.
//! - [`lifecycle`]: sandbox lifecycle, query, snapshot, store, attachment,
//!   export, network, sharing, and cache commands.
//! - [`config`]: live host-layered `config sync` and in-guest `apm config`
//!   porcelain (`status`, `list`, `add`, `replace`, `remove`, `diff`, `apply`,
//!   `rollback`, `discard`).
//! - [`exec`]: `exec`, `shell`, `job`, `forward`, `logs`, `events`, PTY/pipe
//!   pumps, and signal forwarding.
//! - [`transfer`]: workspace seed staging, Terrane seed-pack streaming,
//!   sanitized Git copies, `export git-bundle`, and `inspect-files`.
//! - [`format`]: human-readable table and key-value output formatters.

mod config;
mod exec;
mod format;
mod lifecycle;
mod rpc;
mod spec_builder;
mod transfer;

use std::path::PathBuf;

use aos_sandbox_core::cli::{
    COMMANDS, Invocation, generate_completions, parse as parse_cli, render_command_help,
    render_help, resolve as resolve_word,
};
use aos_sandbox_core::layout::daemon_socket;

use rpc::{CliClient, has_flag};

pub use lifecycle::build_apm_install_argv;
pub use transfer::{prepare_sanitized_git_seed, sanitize_git_config};

/// Process-level options forwarded by a wrapper CLI (such as `aos --json sandbox ...`)
/// into the sandbox CLI entry point.
#[derive(Debug, Clone, Default)]
pub struct CliRunOptions {
    /// Emit machine-readable JSON even when `--json` is not repeated after the subcommand.
    pub json: bool,
}

/// Guest-side path where a parent sandbox's attenuated daemon socket is
/// bind-mounted when `spec.nesting.max_depth > 0`.
pub const IN_SANDBOX_DAEMON_SOCKET: &str = "/run/host/sandbox.sock";

/// Resolves the daemon Unix socket path:
/// 1. Explicit `AOS_SANDBOX_SOCKET` override when set and non-empty.
/// 2. `/run/host/sandbox.sock` when present (running inside a nested-capable sandbox).
/// 3. Host default `/run/aos-sandbox/daemon.sock`.
#[must_use]
pub fn resolve_daemon_socket_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("AOS_SANDBOX_SOCKET")
        && !explicit.is_empty()
    {
        return PathBuf::from(explicit);
    }
    let guest_sock = PathBuf::from(IN_SANDBOX_DAEMON_SOCKET);
    if guest_sock.exists() {
        return guest_sock;
    }
    PathBuf::from(daemon_socket())
}

/// Runs the `aos-sandbox` CLI and returns the POSIX process exit code.
#[must_use]
pub fn run_cli(args: &[String]) -> i32 {
    run_cli_with_options("aos-sandbox", args, CliRunOptions::default())
}

/// Runs the sandbox CLI with an explicit display program name (e.g. `"aos sandbox"`).
#[must_use]
pub fn run_cli_with_name(program: &str, args: &[String]) -> i32 {
    run_cli_with_options(program, args, CliRunOptions::default())
}

fn normalize_command_alias(word: &str) -> &str {
    match word {
        "rm" => "remove",
        "ls" | "ps" => "list",
        other => other,
    }
}

/// Detects per-command help invocations (`help <cmd> [sub]` or
/// `<cmd> [sub] --help|-h`) without intercepting `-h`/`--help` tokens that
/// appear after `--` or inside a trailing guest command for `rest` commands
/// like `exec` or `store install`.
fn extract_help_words(normalized_args: &[String]) -> Option<Vec<&str>> {
    let first = normalized_args.first()?.as_str();
    if first == "help" {
        let rest: Vec<&str> = normalized_args[1..]
            .iter()
            .take_while(|tok| !tok.starts_with('-'))
            .map(String::as_str)
            .collect();
        return Some(rest);
    }

    if first == "completions" {
        if normalized_args[1..]
            .iter()
            .take_while(|tok| tok.as_str() != "--")
            .any(|tok| matches!(tok.as_str(), "-h" | "--help"))
        {
            return Some(vec!["completions"]);
        }
        return None;
    }

    let top_words: Vec<&str> = COMMANDS
        .iter()
        .filter_map(|cmd| cmd.words.first().copied())
        .collect();
    let resolved_first = resolve_word(&top_words, first).ok()?;
    let group: Vec<_> = COMMANDS
        .iter()
        .filter(|cmd| cmd.words.first().copied() == Some(resolved_first))
        .collect();

    if let Some(cmd) = group.iter().find(|cmd| cmd.words.len() == 1) {
        let mut positional_seen = 0usize;
        let mut skip_next_flag_value = false;
        for tok in &normalized_args[1..] {
            if skip_next_flag_value {
                skip_next_flag_value = false;
                continue;
            }
            if tok == "--" {
                break;
            }
            if matches!(tok.as_str(), "-h" | "--help") {
                return Some(vec![resolved_first]);
            }
            if let Some(flag_body) = tok.strip_prefix("--") {
                if !flag_body.contains('=')
                    && cmd
                        .flags
                        .iter()
                        .any(|f| f.long == flag_body && f.value.is_some())
                {
                    skip_next_flag_value = true;
                }
                continue;
            }
            if tok.starts_with('-') && tok != "-" {
                continue;
            }
            positional_seen += 1;
            if cmd.rest && positional_seen >= cmd.args.len() {
                break;
            }
        }
        return None;
    }

    // Two-word command group: check `<group> --help` and `<group> <sub> --help`.
    let second = normalized_args.get(1)?.as_str();
    if matches!(second, "-h" | "--help") {
        return Some(vec![resolved_first]);
    }
    if second == "--" || second.starts_with('-') {
        return None;
    }
    let sub_words: Vec<&str> = group
        .iter()
        .filter_map(|cmd| cmd.words.get(1).copied())
        .collect();
    let resolved_second = resolve_word(&sub_words, second).ok()?;
    let cmd = group
        .iter()
        .find(|cmd| cmd.words == [resolved_first, resolved_second])?;

    let mut positional_seen = 0usize;
    let mut skip_next_flag_value = false;
    for tok in &normalized_args[2..] {
        if skip_next_flag_value {
            skip_next_flag_value = false;
            continue;
        }
        if tok == "--" {
            break;
        }
        if matches!(tok.as_str(), "-h" | "--help") {
            return Some(vec![resolved_first, resolved_second]);
        }
        if let Some(flag_body) = tok.strip_prefix("--") {
            if !flag_body.contains('=')
                && cmd
                    .flags
                    .iter()
                    .any(|f| f.long == flag_body && f.value.is_some())
            {
                skip_next_flag_value = true;
            }
            continue;
        }
        if tok.starts_with('-') && tok != "-" {
            continue;
        }
        positional_seen += 1;
        if cmd.rest && positional_seen >= cmd.args.len() {
            break;
        }
    }
    None
}

/// Runs the sandbox CLI with an explicit display program name and caller options.
#[must_use]
pub fn run_cli_with_options(program: &str, args: &[String], options: CliRunOptions) -> i32 {
    if args.is_empty() || (args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help" | "help"))
    {
        print!("{}", render_help(program));
        return 0;
    }

    let mut normalized_args: Vec<String> = args.to_vec();
    if let Some(first) = normalized_args.first_mut() {
        let replacement = normalize_command_alias(first);
        if replacement != first.as_str() {
            *first = replacement.to_string();
        }
    }
    if normalized_args.first().map(String::as_str) == Some("help")
        && let Some(second) = normalized_args.get_mut(1)
    {
        let replacement = normalize_command_alias(second);
        if replacement != second.as_str() {
            *second = replacement.to_string();
        }
    }

    if let Some(help_words) = extract_help_words(&normalized_args) {
        if help_words.is_empty() {
            print!("{}", render_help(program));
            return 0;
        }
        if let Some(text) = render_command_help(program, &help_words) {
            print!("{text}");
            return 0;
        }
        eprintln!("{program}: unknownCommand: {}", help_words.join(" "));
        return 2;
    }

    if normalized_args[0] == "completions" {
        let Some(shell) = normalized_args.get(1).map(String::as_str) else {
            eprintln!("{program}: usage: {program} completions <bash|fish|zsh>");
            return 2;
        };
        if let Some(script) = generate_completions(program, shell) {
            print!("{script}");
            return 0;
        }
        eprintln!("{program}: unsupported shell `{shell}` (expected bash, fish, or zsh)");
        return 2;
    }

    let invocation = match parse_cli(&normalized_args) {
        Ok(inv) => inv,
        Err(err) => {
            let (code, about) = err.code();
            if about.is_empty() {
                eprintln!("{program}: {code}");
            } else {
                eprintln!("{program}: {code}: {}", about.join(" "));
            }
            return 2;
        }
    };

    let sock_path = resolve_daemon_socket_path();
    let json_output = options.json || has_flag(&invocation, "json");
    let client = CliClient::new(&sock_path, program, json_output);

    match execute_invocation(&client, &invocation) {
        Ok(code) => code,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("{program}: {msg}");
            }
            code
        }
    }
}

fn execute_invocation(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let words = inv.command.words;

    match words {
        ["list"] => lifecycle::cmd_list(client, inv),
        ["limits"] => lifecycle::cmd_limits(client),
        ["create"] => lifecycle::cmd_create(client, inv),
        ["configure"] => lifecycle::cmd_configure(client, inv),
        ["fork"] => lifecycle::cmd_fork(client, inv),
        ["hibernate"] => lifecycle::cmd_hibernate(client, inv),
        ["start"] => lifecycle::cmd_start(client, inv),
        ["stop"] | ["freeze"] | ["thaw"] | ["remove"] | ["cache", "clear"] => {
            lifecycle::cmd_simple_action(client, inv)
        }
        ["repair"] => lifecycle::cmd_repair(client, inv),
        ["status"]
        | ["stats"]
        | ["access"]
        | ["sessions"]
        | ["store", "list"]
        | ["net", "show"]
        | ["cache", "status"] => lifecycle::cmd_query(client, inv),
        ["wait"] => lifecycle::cmd_wait(client, inv),

        ["exec"] => exec::cmd_exec(client, inv, false),
        ["shell"] => exec::cmd_exec(client, inv, true),
        ["forward"] => exec::cmd_forward(client, inv),
        ["job", sub] => exec::cmd_job(client, inv, sub),
        ["logs"] | ["events"] => exec::cmd_logs_or_events(client, inv),

        ["snapshot", "create"] => lifecycle::cmd_named_op(client, inv, "snapshot"),
        ["snapshot", "list"] => lifecycle::cmd_list_names(client, inv, "snapshots"),
        ["snapshot", "delete"] => lifecycle::cmd_named_op(client, inv, "snapshot-delete"),
        ["snapshot", "publish"] => lifecycle::cmd_snapshot_publish(client, inv),
        ["restore"] => lifecycle::cmd_restore(client, inv),

        ["store", "add"] => lifecycle::cmd_store_root_edit(client, inv, true),
        ["store", "install"] => lifecycle::cmd_store_install(client, inv),
        ["store", "remove"] => lifecycle::cmd_store_root_edit(client, inv, false),

        ["attach"] => lifecycle::cmd_attach(client, inv),
        ["detach"] => lifecycle::cmd_named_op(client, inv, "detach"),
        ["refresh"] => lifecycle::cmd_refresh(client, inv),

        ["export", "create"] => lifecycle::cmd_export_create(client, inv),
        ["export", "list"] => lifecycle::cmd_list_names(client, inv, "exports"),
        ["export", "delete"] => lifecycle::cmd_named_op(client, inv, "export-delete"),
        ["export", "path"] => lifecycle::cmd_export_path(client, inv),
        ["export", "git-bundle"] => transfer::cmd_export_git_bundle(client, inv),
        ["export", "terrane"] => transfer::cmd_export_terrane(client, inv),
        ["inspect-files"] => transfer::cmd_inspect_files(client, inv),

        ["net", "allow"] | ["net", "deny"] => lifecycle::cmd_net_rule(client, inv),
        ["share"] => lifecycle::cmd_share(client, inv),
        ["unshare"] => lifecycle::cmd_unshare(client, inv),

        ["config", "sync"] => config::cmd_config_sync(client, inv),
        ["config", sub] => config::cmd_config_ctl(client, inv, sub),

        _ => Err((2, format!("unhandled command `{}`", words.join(" ")))),
    }
}

#[cfg(test)]
mod tests {
    use super::extract_help_words;

    fn owned(tokens: &[&str]) -> Vec<String> {
        tokens.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn extract_help_words_detects_subcommand_help_without_stealing_exec_args() {
        assert_eq!(
            extract_help_words(&owned(&["create", "--help"])),
            Some(vec!["create"])
        );
        assert_eq!(
            extract_help_words(&owned(&["config", "-h"])),
            Some(vec!["config"])
        );
        assert_eq!(
            extract_help_words(&owned(&["config", "sync", "--help"])),
            Some(vec!["config", "sync"])
        );
        assert_eq!(
            extract_help_words(&owned(&["help", "snapshot", "publish"])),
            Some(vec!["snapshot", "publish"])
        );
        assert_eq!(
            extract_help_words(&owned(&["exec", "--help"])),
            Some(vec!["exec"])
        );
        assert_eq!(
            extract_help_words(&owned(&["exec", "--user", "sandbox", "-h"])),
            Some(vec!["exec"])
        );

        // Trailing guest command flags and `--` separators must pass through untouched.
        assert_eq!(
            extract_help_words(&owned(&["exec", "dev", "ls", "--help"])),
            None
        );
        assert_eq!(
            extract_help_words(&owned(&["exec", "dev", "--", "--help"])),
            None
        );
        assert_eq!(
            extract_help_words(&owned(&["store", "install", "dev", "ripgrep", "--help"])),
            None
        );
    }
}
