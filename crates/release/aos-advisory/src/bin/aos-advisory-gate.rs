//! Standalone CLI entry point for AOS dependency advisory checks, scanning,
//! native-inventory refresh, and release disposition verification.

use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use clap::{Parser, Subcommand};

use aos_advisory::advisory::disposition::{
    DispositionRequest, generate_disposition, verify_disposition_files,
};
use aos_advisory::advisory::inventory::refresh_native_inventory;
use aos_advisory::advisory::snapshot::refresh_snapshot;
use aos_advisory::advisory::{
    ADVISORY_CLI_SCHEMA, AdvisoryJsonEnvelope, CheckOptions, evaluate_check_with_options,
    evaluate_status, locate_repository_root_from, parse_today, render_check_human,
    render_generate_human, render_refresh_human, render_refresh_snapshot_human,
    render_status_human, render_verify_human,
};
use aos_advisory::scan::{LiveQueryConfig, evaluate_scan, render_scan_human};

#[derive(Parser)]
#[command(
    name = "aos-advisory-gate",
    about = "AOS dependency advisory verification, scanning, and disposition tool"
)]
struct Cli {
    /// Emit machine-readable JSON on stdout
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Summarize advisory snapshot freshness, native inventory, and exceptions
    Status {
        #[arg(long, value_name = "YYYY-MM-DD")]
        today: Option<String>,
    },
    /// Run advisory freshness, exception, native-inventory, and gate verification
    Check {
        /// Repository root used to resolve relative recipe, patch, and lockfile paths
        #[arg(long, value_name = "PATH")]
        repository: Option<PathBuf>,
        /// Override path to snapshot.json
        #[arg(long, value_name = "PATH")]
        snapshot: Option<PathBuf>,
        /// Override path to exceptions.json
        #[arg(long, value_name = "PATH")]
        exceptions: Option<PathBuf>,
        /// Override path to native-inventory.json
        #[arg(long, value_name = "PATH")]
        native_inventory: Option<PathBuf>,
        /// Repository-relative Cargo.lock path to preload and validate (repeatable)
        #[arg(long, value_name = "REL")]
        lock: Vec<String>,
        /// Path to a cargo-deny -f json JSONL report (repeatable)
        #[arg(long, value_name = "JSONL")]
        cargo_report: Vec<PathBuf>,
        /// ISO calendar date for live freshness and expiry checks
        #[arg(long, value_name = "YYYY-MM-DD", conflicts_with = "hermetic")]
        today: Option<String>,
        /// Validate deterministically against snapshot.generated_on without wall-clock checks
        #[arg(long, conflicts_with = "today")]
        hermetic: bool,
        /// Skip running nix-build -A checks.advisories
        #[arg(long)]
        offline: bool,
    },
    /// Scan SBOM or native-inventory packages against offline or live OSV/GHSA data
    Scan {
        #[arg(long, value_name = "SPDX_JSON")]
        sbom: Option<PathBuf>,
        #[arg(long)]
        live: bool,
        #[arg(long, value_name = "URL", requires = "live")]
        osv_url: Option<String>,
        #[arg(long, requires = "live")]
        ghsa: bool,
        #[arg(long, value_name = "URL", requires = "ghsa")]
        ghsa_url: Option<String>,
        #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
        token_env: String,
        #[arg(long, value_name = "PATH")]
        osv_report: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[arg(long, value_name = "YYYY-MM-DD")]
        today: Option<String>,
    },
    /// Recompute native inventory versions and patch SHA-256 digests
    RefreshInventory {
        #[arg(long)]
        check: bool,
    },
    /// Validate or update advisory snapshot metadata
    RefreshSnapshot {
        #[arg(long, value_name = "YYYY-MM-DD")]
        today: Option<String>,
        #[arg(long, value_name = "COMMIT")]
        rustsec_rev: Option<String>,
        #[arg(long, value_name = "DAYS")]
        maximum_age_days: Option<i64>,
        #[arg(long)]
        check: bool,
    },
    /// Generate a canonical release advisory-disposition.json
    GenerateDisposition {
        #[arg(long, value_name = "PLAN_JSON")]
        plan: PathBuf,
        #[arg(long, value_name = "SBOM_SPDX_JSON")]
        sbom: PathBuf,
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
        #[arg(long, value_name = "YYYY-MM-DD")]
        today: Option<String>,
        #[arg(long, value_name = "PATH")]
        osv_report: Option<PathBuf>,
        #[arg(long)]
        live: bool,
        #[arg(long, value_name = "URL", requires = "live")]
        osv_url: Option<String>,
        #[arg(long, requires = "live")]
        ghsa: bool,
        #[arg(long, value_name = "URL", requires = "ghsa")]
        ghsa_url: Option<String>,
        #[arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")]
        token_env: String,
        #[arg(long)]
        allow_unresolved: bool,
        #[arg(long, default_value = "release-security-review", value_name = "ID")]
        authority: String,
    },
    /// Verify an existing advisory-disposition.json offline
    VerifyDisposition {
        #[arg(long, value_name = "PLAN_JSON")]
        plan: PathBuf,
        #[arg(long, value_name = "SBOM_SPDX_JSON")]
        sbom: PathBuf,
        #[arg(long, value_name = "PATH")]
        disposition: PathBuf,
    },
}

fn locate_repo() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    locate_repository_root_from(&cwd)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let printer = Printer::new(0, false, cli.json);
    match run(&cli, &printer).await {
        Ok(passed) => {
            if !passed {
                std::process::exit(1);
            }
        }
        Err(err) => {
            printer.error(&format!("{err:#}"));
            std::process::exit(1);
        }
    }
}

fn emit_envelope<T: serde::Serialize>(
    printer: &Printer,
    command: &'static str,
    payload: &T,
) -> Result<()> {
    printer.json_value(&AdvisoryJsonEnvelope {
        schema_version: ADVISORY_CLI_SCHEMA,
        command,
        payload,
    })?;
    Ok(())
}

async fn run(cli: &Cli, printer: &Printer) -> Result<bool> {
    match &cli.command {
        Command::Status { today } => run_status(cli.json, today.as_deref(), printer),
        Command::Check {
            repository,
            snapshot,
            exceptions,
            native_inventory,
            lock,
            cargo_report,
            today,
            hermetic,
            offline,
        } => run_check(
            cli.json,
            CheckArgs {
                repository: repository.as_ref(),
                snapshot: snapshot.as_ref(),
                exceptions: exceptions.as_ref(),
                native_inventory: native_inventory.as_ref(),
                lock,
                cargo_report,
                today: today.as_deref(),
                hermetic: *hermetic,
                offline: *offline,
            },
            printer,
        ),
        Command::Scan {
            sbom,
            live,
            osv_url,
            ghsa,
            ghsa_url,
            token_env,
            osv_report,
            output,
            today,
        } => {
            run_scan(
                cli.json,
                ScanArgs {
                    sbom: sbom.as_deref(),
                    live: *live,
                    osv_url: osv_url.as_deref(),
                    ghsa: *ghsa,
                    ghsa_url: ghsa_url.as_deref(),
                    token_env,
                    osv_report: osv_report.as_deref(),
                    output: output.as_deref(),
                    today: today.as_deref(),
                },
                printer,
            )
            .await
        }
        Command::RefreshInventory { check } => run_refresh_inventory(cli.json, *check, printer),
        Command::RefreshSnapshot {
            today,
            rustsec_rev,
            maximum_age_days,
            check,
        } => run_refresh_snapshot(
            cli.json,
            today.as_deref(),
            rustsec_rev.as_deref(),
            *maximum_age_days,
            *check,
            printer,
        ),
        Command::GenerateDisposition {
            plan,
            sbom,
            output,
            today,
            osv_report,
            live,
            osv_url,
            ghsa,
            ghsa_url,
            token_env,
            allow_unresolved,
            authority,
        } => {
            run_generate_disposition(
                cli.json,
                GenerateDispositionArgs {
                    plan,
                    sbom,
                    output,
                    today: today.as_deref(),
                    osv_report: osv_report.as_deref(),
                    live: *live,
                    osv_url: osv_url.as_deref(),
                    ghsa: *ghsa,
                    ghsa_url: ghsa_url.as_deref(),
                    token_env,
                    allow_unresolved: *allow_unresolved,
                    authority,
                },
                printer,
            )
            .await
        }
        Command::VerifyDisposition {
            plan,
            sbom,
            disposition,
        } => run_verify_disposition(cli.json, plan, sbom, disposition, printer),
    }
}

struct CheckArgs<'a> {
    repository: Option<&'a PathBuf>,
    snapshot: Option<&'a PathBuf>,
    exceptions: Option<&'a PathBuf>,
    native_inventory: Option<&'a PathBuf>,
    lock: &'a [String],
    cargo_report: &'a [PathBuf],
    today: Option<&'a str>,
    hermetic: bool,
    offline: bool,
}

struct ScanArgs<'a> {
    sbom: Option<&'a std::path::Path>,
    live: bool,
    osv_url: Option<&'a str>,
    ghsa: bool,
    ghsa_url: Option<&'a str>,
    token_env: &'a str,
    osv_report: Option<&'a std::path::Path>,
    output: Option<&'a std::path::Path>,
    today: Option<&'a str>,
}

struct GenerateDispositionArgs<'a> {
    plan: &'a std::path::Path,
    sbom: &'a std::path::Path,
    output: &'a std::path::Path,
    today: Option<&'a str>,
    osv_report: Option<&'a std::path::Path>,
    live: bool,
    osv_url: Option<&'a str>,
    ghsa: bool,
    ghsa_url: Option<&'a str>,
    token_env: &'a str,
    allow_unresolved: bool,
    authority: &'a str,
}

fn run_status(json: bool, today: Option<&str>, printer: &Printer) -> Result<bool> {
    let date = parse_today(today)?;
    let repo = locate_repo()?;
    let report = evaluate_status(&repo, date, None)?;
    if json {
        emit_envelope(printer, "status", &report)?;
    } else {
        render_status_human(&report, false, printer);
    }
    Ok(true)
}

fn run_check(json: bool, args: CheckArgs<'_>, printer: &Printer) -> Result<bool> {
    let repo = match args.repository {
        Some(path) => path.clone(),
        None => locate_repo()?,
    };
    let date = if args.hermetic {
        None
    } else {
        Some(parse_today(args.today)?)
    };
    let options = CheckOptions {
        repository: repo,
        snapshot: args.snapshot.cloned(),
        exceptions: args.exceptions.cloned(),
        native_inventory: args.native_inventory.cloned(),
        locks: args.lock.to_vec(),
        cargo_reports: args.cargo_report.to_vec(),
        today: date,
        hermetic: args.hermetic,
        offline: args.offline,
    };
    let report = evaluate_check_with_options(&options);
    if json {
        emit_envelope(printer, "check", &report)?;
    } else {
        render_check_human(&report, false, printer);
    }
    Ok(report.passed)
}

async fn run_scan(json: bool, args: ScanArgs<'_>, printer: &Printer) -> Result<bool> {
    let date = parse_today(args.today)?;
    let repo = locate_repo().ok();
    let live_config = args
        .live
        .then(|| LiveQueryConfig::new(args.osv_url, args.ghsa, args.ghsa_url, args.token_env));
    let report = evaluate_scan(
        repo.as_deref(),
        args.sbom,
        args.osv_report,
        live_config.as_ref(),
        args.output,
        date,
    )
    .await?;
    if json {
        printer.json_value(&report)?;
    } else {
        render_scan_human(&report, false, printer);
    }
    Ok(report.unresolved_count == 0)
}

fn run_refresh_inventory(json: bool, check: bool, printer: &Printer) -> Result<bool> {
    let repo = locate_repo()?;
    let report = refresh_native_inventory(&repo, check)?;
    if json {
        emit_envelope(printer, "refresh-inventory", &report)?;
    } else {
        render_refresh_human(&report, false, printer);
    }
    Ok(!(report.check_only && report.drifted))
}

fn run_refresh_snapshot(
    json: bool,
    today: Option<&str>,
    rustsec_rev: Option<&str>,
    maximum_age_days: Option<i64>,
    check: bool,
    printer: &Printer,
) -> Result<bool> {
    let date = parse_today(today)?;
    let repo = locate_repo()?;
    let report = refresh_snapshot(&repo, date, rustsec_rev, maximum_age_days, check)?;
    if json {
        emit_envelope(printer, "refresh-snapshot", &report)?;
    } else {
        render_refresh_snapshot_human(&report, false, printer);
    }
    Ok(report.issues.is_empty() && !(report.check_only && report.changed))
}

async fn run_generate_disposition(
    json: bool,
    args: GenerateDispositionArgs<'_>,
    printer: &Printer,
) -> Result<bool> {
    let date = parse_today(args.today)?;
    let repo = locate_repo()?;
    let reviewed_at = match args.today {
        Some(_) => date.format_rfc3339_midnight(),
        None => humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
    };
    let live_config = args
        .live
        .then(|| LiveQueryConfig::new(args.osv_url, args.ghsa, args.ghsa_url, args.token_env));
    let report = generate_disposition(&DispositionRequest {
        repo: &repo,
        plan_path: args.plan,
        sbom_path: args.sbom,
        output_path: args.output,
        today: date,
        reviewed_at: &reviewed_at,
        authority_id: args.authority,
        osv_report_path: args.osv_report,
        live_config: live_config.as_ref(),
        allow_unresolved: args.allow_unresolved,
    })
    .await?;
    if json {
        emit_envelope(printer, "generate-disposition", &report)?;
    } else {
        render_generate_human(&report, false, printer);
    }
    Ok(true)
}

fn run_verify_disposition(
    json: bool,
    plan: &std::path::Path,
    sbom: &std::path::Path,
    disposition: &std::path::Path,
    printer: &Printer,
) -> Result<bool> {
    let report = verify_disposition_files(plan, sbom, disposition);
    if json {
        emit_envelope(printer, "verify-disposition", &report)?;
    } else {
        render_verify_human(&report, false, printer);
    }
    Ok(report.valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_cli_accepts_pinned_hermetic_gate_arguments() {
        let parsed = Cli::try_parse_from([
            "aos-advisory-gate",
            "check",
            "--repository",
            "/tmp/repo",
            "--snapshot",
            "security/advisories/snapshot.json",
            "--exceptions",
            "security/advisories/exceptions.json",
            "--native-inventory",
            "security/advisories/native-inventory.json",
            "--lock",
            "crates/Cargo.lock",
            "--lock",
            "crates/accache/Cargo.lock",
            "--hermetic",
            "--cargo-report",
            "/tmp/report-a.jsonl",
            "--cargo-report",
            "/tmp/report-b.jsonl",
        ]);
        let cli = match parsed {
            Ok(cli) => cli,
            Err(err) => panic!("expected CLI parse to succeed: {err}"),
        };
        match cli.command {
            Command::Check {
                repository,
                snapshot,
                exceptions,
                native_inventory,
                lock,
                cargo_report,
                today,
                hermetic,
                offline,
            } => {
                assert_eq!(repository, Some(PathBuf::from("/tmp/repo")));
                assert_eq!(
                    snapshot,
                    Some(PathBuf::from("security/advisories/snapshot.json"))
                );
                assert_eq!(
                    exceptions,
                    Some(PathBuf::from("security/advisories/exceptions.json"))
                );
                assert_eq!(
                    native_inventory,
                    Some(PathBuf::from("security/advisories/native-inventory.json"))
                );
                assert_eq!(lock, vec!["crates/Cargo.lock", "crates/accache/Cargo.lock"]);
                assert_eq!(
                    cargo_report,
                    vec![
                        PathBuf::from("/tmp/report-a.jsonl"),
                        PathBuf::from("/tmp/report-b.jsonl"),
                    ]
                );
                assert_eq!(today, None);
                assert!(hermetic);
                assert!(!offline);
            }
            _ => panic!("expected Check command"),
        }
    }

    #[test]
    fn check_cli_rejects_today_and_hermetic_together() {
        let parsed = Cli::try_parse_from([
            "aos-advisory-gate",
            "check",
            "--today",
            "2026-10-22",
            "--hermetic",
        ]);
        assert!(parsed.is_err());
    }
}
