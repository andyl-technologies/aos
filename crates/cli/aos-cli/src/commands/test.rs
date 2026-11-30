//! `aos test` — run the repository's test layers.
//!
//! Tests are Nix derivations under the `checks` attribute, grouped into
//! five layers of increasing cost: `eval` (pure evaluation checks), `rust`
//! (parallel nextest checks), `build` (package build checks), `vm` (QEMU VM
//! integration tests), and `fleet` (multi-VM fleet tests). A subcommand runs one layer
//! (optionally a single named suite); with no subcommand, all five run
//! in sequence with a pass/fail summary. Concurrency maps to
//! `nix-build --max-jobs`, defaulting to the host CPU count. The eval layer
//! runs its independent suites in separate evaluator processes.
//!
//! `aos test fleet <suite> --interactive` is special: it builds the
//! suite's `driverInteractive` launcher and `exec`s it, booting the
//! fleet outside the Nix sandbox with SSH access for debugging.

use std::collections::VecDeque;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::thread::available_parallelism;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::cli::TestCmd;
use crate::error::CliError;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_nix::NixRunner;

const EVAL_SUITE_LIMIT: Duration = Duration::from_secs(120);

/// Resolve the concurrency cap for `aos test`.
///
/// `aos test -j N` wins. With no override, default to host CPU count
/// (`nproc`); the harness is race-free at any concurrency (per-driver-
/// PID mcast endpoint in aos_test_driver/qemu.py, per-PID vsock CID in
/// firecracker.py, system-ready gate in __main__.py), so the default
/// just makes the most of the box. Falls back to 1 if the platform
/// refuses to report parallelism — pre-change behaviour was effectively
/// serial, so a single-job floor preserves it.
fn resolve_jobs(explicit: Option<usize>) -> usize {
    if let Some(n) = explicit {
        return n.max(1);
    }
    available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// Validate that a test suite name contains only safe characters for
/// interpolation into Nix attribute paths.
fn validate_suite_name(suite: &str) -> Result<()> {
    if !suite
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        anyhow::bail!("invalid test suite name: {suite}");
    }
    Ok(())
}

/// Loose sanity check on an SSH public key string. Rejects empty input
/// and anything that doesn't start with one of the OpenSSH key-type
/// prefixes — full pubkey parsing is left to sshd inside the guest.
fn validate_pubkey_string(key: &str) -> Result<()> {
    if key.is_empty() {
        anyhow::bail!("--ssh-authorized-key must not be empty");
    }
    if key.contains('\n') {
        anyhow::bail!("--ssh-authorized-key must be a single line");
    }
    if !key.starts_with("ssh-")
        && !key.starts_with("ecdsa-")
        && !key.starts_with("sk-ssh-")
        && !key.starts_with("sk-ecdsa-")
    {
        anyhow::bail!(
            "--ssh-authorized-key does not look like an OpenSSH public key \
             (expected a line starting with `ssh-…`, `ecdsa-…`, or `sk-…`)"
        );
    }
    Ok(())
}

/// Escape a string for embedding inside a Nix double-quoted string literal.
/// Covers the four sequences Nix interprets: `\\`, `\"`, `\${`, and `\n`.
fn nix_string_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            // Forbid the `${...}` antiquote sequence by escaping the `$`
            // whenever it precedes a `{`. Cheaper to escape every `$` —
            // the result is still a valid string literal and identical
            // when read back.
            '$' => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `aos test [subcommand]` — run test layers.
///
/// Runs the selected layer (or all layers when `cmd` is `None`) at the
/// resolved concurrency.
///
/// # Errors
///
/// Returns an error if a suite name or SSH key fails validation, if any
/// test derivation fails to build (i.e. a test fails), or — in the
/// `--interactive` fleet case — if the launcher cannot be built or
/// `exec`ed.
pub fn run(
    nix: &NixRunner,
    printer: &Printer,
    cmd: &Option<TestCmd>,
    jobs: Option<usize>,
) -> Result<()> {
    let jobs = resolve_jobs(jobs);
    match cmd {
        Some(TestCmd::Eval { suite }) => match suite {
            Some(suite) => {
                validate_suite_name(suite)?;
                run_layer(
                    nix,
                    printer,
                    &format!("checks.eval-suites.{suite}"),
                    &format!("eval/{suite}"),
                    jobs,
                    Some(EVAL_SUITE_LIMIT),
                )
            }
            None => run_eval_layer(nix, printer, jobs),
        },
        Some(TestCmd::Rust { suite }) => {
            let attr = suite_attr("checks.rust", suite.as_deref())?;
            let label = suite_label("rust", suite.as_deref());
            run_layer(nix, printer, &attr, &label, jobs, None)
        }
        Some(TestCmd::Build) => run_layer(nix, printer, "checks.build", "build", jobs, None),
        Some(TestCmd::Vm { suite }) => {
            let attr = match suite {
                Some(s) => {
                    validate_suite_name(s)?;
                    format!("checks.vm.{s}")
                }
                None => "checks.vm".to_string(),
            };
            let label = match suite {
                Some(s) => format!("vm/{s}"),
                None => "vm".to_string(),
            };
            run_layer(nix, printer, &attr, &label, jobs, None)
        }
        Some(TestCmd::Fleet {
            suite,
            interactive,
            ssh_authorized_key,
        }) => {
            if *interactive {
                return run_fleet_interactive(
                    nix,
                    printer,
                    suite.as_deref(),
                    ssh_authorized_key.as_deref(),
                );
            }
            let attr = match suite {
                Some(s) => {
                    validate_suite_name(s)?;
                    format!("checks.fleet.{s}")
                }
                None => "checks.fleet".to_string(),
            };
            let label = match suite {
                Some(s) => format!("fleet/{s}"),
                None => "fleet".to_string(),
            };
            run_layer(nix, printer, &attr, &label, jobs, None)
        }
        None => run_all(nix, printer, jobs),
    }
}

/// Run all test layers sequentially and produce a summary.
fn run_all(nix: &NixRunner, printer: &Printer, jobs: usize) -> Result<()> {
    let layers: &[(&str, &str)] = &[
        ("checks.eval", "eval"),
        ("checks.rust", "rust"),
        ("checks.build", "build"),
        ("checks.vm", "vm"),
        ("checks.fleet", "fleet"),
    ];

    let total = layers.len();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut failures: Vec<String> = Vec::new();

    for (i, (attr, label)) in layers.iter().enumerate() {
        printer.step(i + 1, total, &format!("Running {label} tests..."));

        let spinner = printer.activity(&format!("testing {label}"));
        let result = if *label == "eval" {
            build_eval_suites(nix, printer, jobs).map(|_| ())
        } else {
            nix.build_with_max_jobs(attr, None, jobs).map(|_| ())
        }
        .with_context(|| format!("test layer '{label}'"));
        spinner.finish_and_clear();

        match result {
            Ok(_) => {
                printer.success(&format!("  {label}: passed"));
                passed += 1;
            }
            Err(err) => {
                if printer.mode() != OutputMode::Json {
                    printer.error(&format!("  {label}: FAILED"));
                }
                if printer.mode() == OutputMode::Verbose {
                    printer.plain(&format!("    {err:#}"));
                }
                failures.push(label.to_string());
                failed += 1;
            }
        }
    }

    // Summary.
    printer.plain("");
    printer.header("Test Summary");
    printer.kv("Passed", &passed.to_string());
    printer.kv("Failed", &failed.to_string());

    if printer.json_if_active(&serde_json::json!({
        "passed": passed,
        "failed": failed,
        "failures": failures,
    })) {
        if failed > 0 {
            return Err(CliError::AlreadyReported { exit_code: 1 }.into());
        }
        return Ok(());
    }

    if failed > 0 {
        printer.error(&format!(
            "{failed} test layer(s) failed: {}",
            failures.join(", ")
        ));
        anyhow::bail!("{failed} test layer(s) failed");
    }

    printer.success("All tests passed");
    Ok(())
}

/// Returns a checked Nix attribute path for an optional suite.
fn suite_attr(root: &str, suite: Option<&str>) -> Result<String> {
    match suite {
        Some(suite) => {
            validate_suite_name(suite)?;
            Ok(format!("{root}.{suite}"))
        }
        None => Ok(root.to_string()),
    }
}

/// Returns the display label for an optional suite.
fn suite_label(root: &str, suite: Option<&str>) -> String {
    suite.map_or_else(|| root.to_string(), |suite| format!("{root}/{suite}"))
}

/// Builds every eval suite while bounding evaluator memory use.
fn build_eval_suites(
    nix: &NixRunner,
    printer: &Printer,
    jobs: usize,
) -> Result<Vec<(String, PathBuf)>> {
    let root = nix_string_quote(&nix.root().to_string_lossy());
    let expression = format!("builtins.attrNames ((import {root} {{}}).checks.eval-suites)");
    let suites: Vec<String> =
        serde_json::from_value(nix.eval_expr_json_with_timeout(&expression, EVAL_SUITE_LIMIT)?)
            .context("decoding eval suite names")?;
    anyhow::ensure!(!suites.is_empty(), "the eval suite set is empty");
    for suite in &suites {
        validate_suite_name(suite)?;
    }

    // Each evaluator holds a module graph. Four concurrent evaluators slowed
    // these suites down, so keep the bound below that measured limit.
    let evaluator_count = jobs.min(2);
    let build_jobs = jobs.div_ceil(evaluator_count);
    let queue = Mutex::new(VecDeque::from(suites));
    let failed = AtomicBool::new(false);
    let mut results = thread::scope(|scope| {
        let handles = (0..evaluator_count)
            .map(|_| {
                let queue = &queue;
                let failed = &failed;
                scope.spawn(move || -> Result<Vec<_>> {
                    let mut completed = Vec::new();

                    loop {
                        if failed.load(Ordering::Acquire) {
                            break;
                        }
                        let suite = queue
                            .lock()
                            .map_err(|_| anyhow::anyhow!("eval suite queue was poisoned"))?
                            .pop_front();
                        let Some(suite) = suite else { break };
                        let attr = format!("checks.eval-suites.{suite}");
                        printer.info(&format!("eval/{suite}: starting"));
                        let started = Instant::now();
                        let result = nix.build_with_max_jobs_timeout(
                            &attr,
                            None,
                            build_jobs,
                            EVAL_SUITE_LIMIT,
                        );
                        let status = if result.is_ok() { "passed" } else { "failed" };
                        printer.info(&format!(
                            "eval/{suite}: {status} in {:.1}s",
                            started.elapsed().as_secs_f64()
                        ));
                        if result.is_err() {
                            failed.store(true, Ordering::Release);
                        }
                        completed.push((suite, result));
                    }

                    Ok(completed)
                })
            })
            .collect::<Vec<_>>();

        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("an eval suite worker panicked"))?
            })
            .collect::<Result<Vec<_>>>()
    })?
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    results.sort_by(|left, right| left.0.cmp(&right.0));

    let mut built = Vec::with_capacity(results.len());
    for (suite, result) in results {
        let path = result.with_context(|| format!("eval suite '{suite}'"))?;
        built.push((suite, path));
    }

    Ok(built)
}

/// Runs the complete eval layer through independent Nix evaluators.
fn run_eval_layer(nix: &NixRunner, printer: &Printer, jobs: usize) -> Result<()> {
    printer.info("Running eval suites...");

    let spinner = printer.activity("testing eval");
    let result = build_eval_suites(nix, printer, jobs);
    spinner.finish_and_clear();

    match result {
        Ok(suites) => {
            if printer.json_if_active(&serde_json::json!({
                "layer": "eval",
                "status": "pass",
                "suites": suites.iter().map(|(name, path)| serde_json::json!({
                    "name": name,
                    "store_path": path.to_string_lossy(),
                })).collect::<Vec<_>>(),
            })) {
                return Ok(());
            }

            printer.success(&format!("Eval layer passed ({} suites)", suites.len()));
            Ok(())
        }
        Err(error) => {
            if printer.json_if_active(&serde_json::json!({
                "layer": "eval",
                "status": "fail",
                "error": format!("{error:#}"),
            })) {
                return Err(CliError::AlreadyReported {
                    exit_code: crate::error::exit_code(&error),
                }
                .into());
            }

            printer.error("Eval layer FAILED");
            Err(error)
        }
    }
}

/// `aos test fleet <suite> --interactive --ssh-authorized-key <key>`.
///
/// Builds `checks.fleet.<suite>.driverInteractive <key>` (a function on the
/// fleet test derivation that returns the launcher derivation) and `exec`s
/// the resulting `bin/run-fleet-interactive`. The launcher boots QEMU
/// outside the sandbox; the user reaches each guest's sshd over the
/// per-machine TCP forward printed by the launcher banner.
fn run_fleet_interactive(
    nix: &NixRunner,
    printer: &Printer,
    suite: Option<&str>,
    ssh_authorized_key: Option<&str>,
) -> Result<()> {
    let suite =
        suite.context("--interactive requires a fleet suite name (e.g. `aos test fleet k3s-combined-worker --interactive …`)")?;
    validate_suite_name(suite)?;
    let key = ssh_authorized_key.context("--interactive requires --ssh-authorized-key")?;
    validate_pubkey_string(key)?;

    let root = nix.root().to_string_lossy().to_string();
    let expr = format!(
        "((import {root_lit} {{}}).checks.fleet.{suite}.driverInteractive) {key_lit}",
        root_lit = nix_string_quote(&root),
        suite = suite,
        key_lit = nix_string_quote(key),
    );

    printer.info(&format!("Building interactive driver for fleet/{suite}..."));
    let spinner = printer.activity(&format!("building fleet/{suite} driverInteractive"));
    let store_path = nix
        .build_expr(&expr)
        .with_context(|| format!("build fleet/{suite} driverInteractive"));
    spinner.finish_and_clear();
    let store_path = store_path?;

    let script = store_path.join("bin/run-fleet-interactive");
    if !script.is_file() {
        anyhow::bail!(
            "driverInteractive build did not produce a launcher at {}",
            script.display()
        );
    }

    printer.success(&format!("Launching fleet/{suite} (Ctrl-C to shut down)"));

    // Reset SIGINT/SIGQUIT to SIG_DFL so the launcher's `trap cleanup INT`
    // takes effect. Bash silently refuses to install a trap on a signal
    // that was SIG_IGN at shell startup, and parent shells set SIG_IGN on
    // SIGINT for backgrounded jobs (`cmd &`); without this reset, Ctrl-C
    // (or `kill -INT`) on a backgrounded `aos test fleet --interactive`
    // would not trigger graceful shutdown — only SIGTERM would. The reset
    // is harmless in the foreground case where SIGINT is already SIG_DFL.
    //
    // SIGQUIT gets the same treatment since shells background-mask both.
    // SAFETY: setting a process-wide signal disposition just before exec
    // is the well-defined Unix idiom for this; the new disposition is
    // inherited verbatim by the launcher.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGQUIT, libc::SIG_DFL);
    }

    // Replace the current process so signals reach the launcher directly,
    // not us. `exec` only returns on failure.
    let err = std::process::Command::new(&script).exec();
    Err(anyhow::anyhow!("exec({}): {err}", script.display()))
}

/// Run a single test layer at the given concurrency.
fn run_layer(
    nix: &NixRunner,
    printer: &Printer,
    attr: &str,
    label: &str,
    jobs: usize,
    limit: Option<Duration>,
) -> Result<()> {
    printer.info(&format!("Running {label} tests (max-jobs={jobs})..."));

    let spinner = printer.activity(&format!("testing {label}"));
    let result = match limit {
        Some(limit) => nix.build_with_max_jobs_timeout(attr, None, jobs, limit),
        None => nix.build_with_max_jobs(attr, None, jobs),
    }
    .with_context(|| format!("test layer '{label}'"));
    spinner.finish_and_clear();

    match result {
        Ok(store_path) => {
            if printer.json_if_active(&serde_json::json!({
                "layer": label,
                "status": "pass",
                "store_path": store_path.to_string_lossy(),
            })) {
                return Ok(());
            }

            printer.success(&format!("Test layer '{label}' passed"));
            Ok(())
        }
        Err(err) => {
            if printer.json_if_active(&serde_json::json!({
                "layer": label,
                "status": "fail",
                "error": format!("{err:#}"),
            })) {
                return Err(CliError::AlreadyReported {
                    exit_code: crate::error::exit_code(&err),
                }
                .into());
            }

            printer.error(&format!("Test layer '{label}' FAILED"));
            Err(err)
        }
    }
}
