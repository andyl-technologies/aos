//! Shared subprocess helpers for `APM_SYSTEM_CONFIG_DIR` integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context, Result};
use serde_json::Value;

use super::cli_harness::{self, git_stdout, output_text};

pub(super) fn run_aos_package(home: &Path, system_dir: &Path, args: &[&str]) -> Result<String> {
    let output = run_aos_package_output(home, system_dir, args)
        .with_context(|| format!("running apm {}", args.join(" ")))?;
    cli_harness::require_success(&output, &format!("apm {}", args.join(" ")))?;
    Ok(output_text(&output))
}

pub(super) fn run_aos_package_json(
    home: &Path,
    system_dir: &Path,
    args: &[&str],
    action: &str,
) -> Result<Value> {
    let output = run_aos_package_output(home, system_dir, args)
        .with_context(|| format!("running apm registry {action}"))?;
    cli_harness::require_success(&output, &format!("apm registry {action}"))?;
    assert!(
        String::from_utf8_lossy(&output.stderr).is_empty(),
        "JSON registry {action} should keep stderr clean:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parsing registry {action} JSON from stdout"))
}

pub(super) fn run_aos_package_output(
    home: &Path,
    system_dir: &Path,
    args: &[&str],
) -> Result<Output> {
    let root = aos_root(system_dir);
    fs::create_dir_all(root.join("etc"))?;
    fs::write(
        root.join("etc/os-release"),
        "NAME=AOS test root\nID=aos\nAOS_PACKAGE_MODULE_LIBRARY=/nix/store/00000000000000000000000000000000-aos-module-library\n",
    )?;

    Command::new(env!("CARGO_BIN_EXE_apm"))
        .env("HOME", home)
        .env("APM_SYSTEM_CONFIG_DIR", system_dir)
        .env("AOS_ROOT", root)
        .args(args)
        .output()
        .context("running apm")
}

/// Sandboxed `$AOS_ROOT` for a fixture, so the persistent `/var/lib/apm`
/// writable layer lands under the test's tempdir instead of the real system.
pub(super) fn aos_root(system_dir: &Path) -> PathBuf {
    system_dir.parent().unwrap_or(system_dir).join("aos-root")
}

pub(super) fn run_apr_json(
    home: &Path,
    system_dir: &Path,
    args: &[&str],
    action: &str,
) -> Result<Value> {
    let output =
        run_apr_output(home, system_dir, args).with_context(|| format!("running apr {action}"))?;
    cli_harness::require_success(&output, &format!("apr {action}"))?;
    assert!(
        String::from_utf8_lossy(&output.stderr).is_empty(),
        "JSON apr {action} should keep stderr clean:\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parsing apr {action} JSON from stdout"))
}

pub(super) fn run_apr(home: &Path, system_dir: &Path, args: &[&str]) -> Result<String> {
    let output = run_apr_output(home, system_dir, args)
        .with_context(|| format!("running apr {}", args.join(" ")))?;
    cli_harness::require_success(&output, &format!("apr {}", args.join(" ")))?;
    Ok(output_text(&output))
}

fn run_apr_output(home: &Path, system_dir: &Path, args: &[&str]) -> Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_apr"))
        .env("HOME", home)
        .env("APM_SYSTEM_CONFIG_DIR", system_dir)
        .env("AOS_ROOT", aos_root(system_dir))
        .args(args)
        .output()
        .context("running apr")
}

pub(super) fn git_ok(cwd: &Path, args: &[&str], context: &str) -> Result<()> {
    git_stdout(cwd, args, context)?;
    Ok(())
}
