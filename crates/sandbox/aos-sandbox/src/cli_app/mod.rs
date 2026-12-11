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

use aos_sandbox_core::cli::{Invocation, generate_completions, parse as parse_cli, render_help};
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

/// Runs the sandbox CLI with an explicit display program name and caller options.
#[must_use]
pub fn run_cli_with_options(program: &str, args: &[String], options: CliRunOptions) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", render_help(program));
        return 0;
    }
    if args[0] == "completions" {
        let Some(shell) = args.get(1).map(String::as_str) else {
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

    let mut normalized_args: Vec<String> = args.to_vec();
    if let Some(first) = normalized_args.first_mut() {
        match first.as_str() {
            "rm" => *first = "remove".to_string(),
            "ls" | "ps" => *first = "list".to_string(),
            _ => {}
        }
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

    let sock_path =
        PathBuf::from(std::env::var("AOS_SANDBOX_SOCKET").unwrap_or_else(|_| daemon_socket()));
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
