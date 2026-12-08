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

async fn run(cli: &Cli, printer: &Printer) -> Result<bool> {
    match &cli.command {
        Command::Status { today } => {
            let date = parse_today(today.as_deref())?;
            let repo = locate_repo()?;
            let report = evaluate_status(&repo, date, None)?;
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "status",
                    payload: &report,
                })?;
            } else {
                render_status_human(&report, false, printer);
            }
            Ok(true)
        }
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
            let repo = match repository {
                Some(path) => path.clone(),
                None => locate_repo()?,
            };
            let date = if *hermetic {
                None
            } else {
                Some(parse_today(today.as_deref())?)
            };
            let options = CheckOptions {
                repository: repo,
                snapshot: snapshot.clone(),
                exceptions: exceptions.clone(),
                native_inventory: native_inventory.clone(),
                locks: lock.clone(),
                cargo_reports: cargo_report.clone(),
                today: date,
                hermetic: *hermetic,
                offline: *offline,
            };
            let report = evaluate_check_with_options(&options);
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "check",
                    payload: &report,
                })?;
            } else {
                render_check_human(&report, false, printer);
            }
            Ok(report.passed)
        }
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
            let date = parse_today(today.as_deref())?;
            let repo = locate_repo().ok();
            let live_config = live.then(|| {
                LiveQueryConfig::new(osv_url.as_deref(), *ghsa, ghsa_url.as_deref(), token_env)
            });
            let report = evaluate_scan(
                repo.as_deref(),
                sbom.as_deref(),
                osv_report.as_deref(),
                live_config.as_ref(),
                output.as_deref(),
                date,
            )
            .await?;
            if cli.json {
                printer.json_value(&report)?;
            } else {
                render_scan_human(&report, false, printer);
            }
            Ok(report.unresolved_count == 0)
        }
        Command::RefreshInventory { check } => {
            let repo = locate_repo()?;
            let report = refresh_native_inventory(&repo, *check)?;
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "refresh-inventory",
                    payload: &report,
                })?;
            } else {
                render_refresh_human(&report, false, printer);
            }
            Ok(!(report.check_only && report.drifted))
        }
        Command::RefreshSnapshot {
            today,
            rustsec_rev,
            maximum_age_days,
            check,
        } => {
            let date = parse_today(today.as_deref())?;
            let repo = locate_repo()?;
            let report = refresh_snapshot(
                &repo,
                date,
                rustsec_rev.as_deref(),
                *maximum_age_days,
                *check,
            )?;
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "refresh-snapshot",
                    payload: &report,
                })?;
            } else {
                render_refresh_snapshot_human(&report, false, printer);
            }
            Ok(report.issues.is_empty() && !(report.check_only && report.changed))
        }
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
            let date = parse_today(today.as_deref())?;
            let repo = locate_repo()?;
            let reviewed_at = match today.as_deref() {
                Some(_) => date.format_rfc3339_midnight(),
                None => humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
            };
            let live_config = live.then(|| {
                LiveQueryConfig::new(osv_url.as_deref(), *ghsa, ghsa_url.as_deref(), token_env)
            });
            let report = generate_disposition(&DispositionRequest {
                repo: &repo,
                plan_path: plan,
                sbom_path: sbom,
                output_path: output,
                today: date,
                reviewed_at: &reviewed_at,
                authority_id: authority,
                osv_report_path: osv_report.as_deref(),
                live_config: live_config.as_ref(),
                allow_unresolved: *allow_unresolved,
            })
            .await?;
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "generate-disposition",
                    payload: &report,
                })?;
            } else {
                render_generate_human(&report, false, printer);
            }
            Ok(true)
        }
        Command::VerifyDisposition {
            plan,
            sbom,
            disposition,
        } => {
            let report = verify_disposition_files(plan, sbom, disposition);
            if cli.json {
                printer.json_value(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: "verify-disposition",
                    payload: &report,
                })?;
            } else {
                render_verify_human(&report, false, printer);
            }
            Ok(report.valid)
        }
    }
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
