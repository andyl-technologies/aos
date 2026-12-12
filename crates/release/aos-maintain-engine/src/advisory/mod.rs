//! Thin adapter wiring `aos maintain advisory` subcommands to [`aos_advisory`]
//! and wrapping results in `aos.maintain/v2` completions.

mod disposition;
mod inspect;
mod refresh;

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use aos_advisory::advisory::{
    ADVISORY_CLI_SCHEMA, AdvisoryJsonEnvelope, CalendarDate, SNAPSHOT_REL_PATH,
    locate_repository_root_from, parse_today,
};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity, NextAction,
    PrimaryValue, escape_terminal,
};
use serde::Serialize;

use crate::options::{Cli, MaintainAdvisoryArgs, MaintainAdvisoryCommand, MaintainArgs};
#[cfg(test)]
use crate::options::{
    MaintainAdvisoryCheckArgs, MaintainAdvisoryStatusArgs, MaintainAdvisoryVerifyDispositionArgs,
};

use super::{completion, current_store, diagnostic, write_json};

use self::disposition::{run_generate_disposition, run_verify_disposition};
use self::inspect::{run_check, run_scan, run_status};
use self::refresh::{run_refresh_inventory, run_refresh_snapshot};

const REPO_NOT_FOUND_HINT: &str =
    "Run from inside an AOS repository checkout containing security/advisories/";

/// Returns the stable maintenance command name for an advisory invocation.
#[must_use]
pub(super) const fn command_name(command: &MaintainAdvisoryArgs) -> &'static str {
    match command.command {
        MaintainAdvisoryCommand::Status(_) => "advisory-status",
        MaintainAdvisoryCommand::Check(_) => "advisory-check",
        MaintainAdvisoryCommand::Scan(_) => "advisory-scan",
        MaintainAdvisoryCommand::RefreshInventory(_) => "advisory-refresh-inventory",
        MaintainAdvisoryCommand::RefreshSnapshot(_) => "advisory-refresh-snapshot",
        MaintainAdvisoryCommand::GenerateDisposition(_) => "advisory-generate-disposition",
        MaintainAdvisoryCommand::VerifyDisposition(_) => "advisory-verify-disposition",
    }
}

/// Returns the progress activity label for long-running advisory checks.
#[must_use]
pub(super) const fn activity_label(command: &MaintainAdvisoryArgs) -> Option<&'static str> {
    match &command.command {
        MaintainAdvisoryCommand::Check(args) if !args.offline => {
            Some("Running advisory freshness, native inventory, and checks.advisories gate")
        }
        MaintainAdvisoryCommand::Scan(args) if args.live => {
            Some("Querying live OSV/GHSA advisory databases")
        }
        MaintainAdvisoryCommand::GenerateDisposition(args) if args.live => {
            Some("Querying live OSV/GHSA advisories and generating canonical disposition")
        }
        _ => None,
    }
}

/// Shared execution context for one advisory subcommand.
struct AdvisoryContext<'a> {
    cli: &'a Cli,
    args: &'a MaintainArgs,
    printer: &'a Printer,
    command: &'static str,
    envelope_command: &'static str,
}

struct AdvisoryOutcome {
    disposition: CommandDisposition,
    values: BTreeMap<String, String>,
    diagnostics: Vec<Diagnostic>,
    primary: Vec<PrimaryValue>,
    next_actions: Vec<NextAction>,
}

impl<'a> AdvisoryContext<'a> {
    fn new(
        cli: &'a Cli,
        args: &'a MaintainArgs,
        printer: &'a Printer,
        command: &'static str,
        envelope_command: &'static str,
    ) -> Self {
        Self {
            cli,
            args,
            printer,
            command,
            envelope_command,
        }
    }

    fn parse_today(
        &self,
        raw: Option<&str>,
    ) -> std::result::Result<CalendarDate, Box<CommandCompletion>> {
        parse_today(raw).map_err(|error| Box::new(self.invalid_date(&error)))
    }

    fn invalid_date(&self, error: &anyhow::Error) -> CommandCompletion {
        completion(
            self.command,
            CommandDisposition::InvalidInvocation,
            CommandData::default(),
            vec![diagnostic(
                "maintain.advisory-invalid-date",
                DiagnosticSeverity::Error,
                &format!("{error:#}"),
            )],
            Vec::new(),
            Vec::new(),
        )
        .unwrap_or_else(|_| {
            fallback_completion(self.command, CommandDisposition::InvalidInvocation)
        })
    }

    fn require_repo(&self) -> Result<std::result::Result<PathBuf, CommandCompletion>> {
        match locate_repository_root() {
            Ok(root) => Ok(Ok(root)),
            Err(error) => Ok(Err(self.operation_failed(
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some(REPO_NOT_FOUND_HINT),
            )?)),
        }
    }

    fn operation_failed(
        &self,
        code: &str,
        summary: &str,
        remediation: Option<&str>,
    ) -> Result<CommandCompletion> {
        let mut values = BTreeMap::new();
        let payload = serde_json::json!({
            "ok": false,
            "code": code,
            "error": summary,
            "remediation": remediation,
        });
        if self.cli.json {
            write_json(&AdvisoryJsonEnvelope {
                schema_version: ADVISORY_CLI_SCHEMA,
                command: self.command,
                payload: &payload,
            })?;
            values.insert("interactiveRendered".to_string(), "true".to_string());
        } else if !self.args.jsonl {
            self.printer
                .error(&format!("{code}: {}", escape_terminal(summary, 4096)));
            if let Some(hint) = remediation {
                self.printer
                    .plain(&format!("Remediation: {}", escape_terminal(hint, 4096)));
            }
            values.insert("interactiveRendered".to_string(), "true".to_string());
        }
        completion(
            self.command,
            CommandDisposition::OperationFailed,
            CommandData {
                values,
                ..CommandData::default()
            },
            vec![error_diagnostic(code, summary, remediation)],
            Vec::new(),
            Vec::new(),
        )
    }

    fn finish_enveloped<T: Serialize>(
        &self,
        payload: &T,
        outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        self.finish_inner(
            || {
                write_json(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: self.envelope_command,
                    payload,
                })
            },
            outcome,
            render_human,
        )
    }

    fn finish_raw_json<T: Serialize>(
        &self,
        payload: &T,
        outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        self.finish_inner(|| write_json(payload), outcome, render_human)
    }

    fn finish_inner(
        &self,
        emit_json: impl FnOnce() -> Result<()>,
        mut outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        if self.cli.json {
            emit_json()?;
            outcome
                .values
                .insert("interactiveRendered".to_string(), "true".to_string());
        } else if !self.args.jsonl {
            render_human();
            outcome
                .values
                .insert("interactiveRendered".to_string(), "true".to_string());
        }
        completion(
            self.command,
            outcome.disposition,
            CommandData {
                values: outcome.values,
                ..CommandData::default()
            },
            outcome.diagnostics,
            outcome.primary,
            outcome.next_actions,
        )
    }
}

fn error_diagnostic(
    code: &str,
    summary: impl Into<String>,
    remediation: Option<&str>,
) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity: DiagnosticSeverity::Error,
        summary: summary.into(),
        detail: None,
        span: None,
        remediation: remediation.map(str::to_string),
    }
}

fn kv_map<const N: usize>(pairs: [(&str, String); N]) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn fallback_completion(command: &str, disposition: CommandDisposition) -> CommandCompletion {
    CommandCompletion {
        result: aos_package_maintenance::presentation::MaintainCommandResult {
            schema_version: aos_package_maintenance::MAINTENANCE_CLI_V2.to_string(),
            command: command.to_string(),
            disposition,
            exit_code: disposition.exit_code(),
            run_id: None,
            data: CommandData::default(),
            primary_values: Vec::new(),
            diagnostics: Vec::new(),
            next_actions: Vec::new(),
        },
    }
}

fn locate_repository_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    if let Ok(coordinates) = super::inventory::repository_coordinates(&cwd)
        && coordinates.root.join(SNAPSHOT_REL_PATH).is_file()
    {
        return Ok(coordinates.root);
    }
    locate_repository_root_from(&cwd)
}

fn load_cached_discovery(args: &MaintainArgs) -> Option<DiscoverySnapshotV1> {
    let (store, _) = current_store(args).ok()?;
    store.read_discovery().ok().flatten()
}

/// Dispatches `aos maintain advisory` subcommands.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// maintenance command completion or when stdout serialization fails.
pub(super) async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainAdvisoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    match &command.command {
        MaintainAdvisoryCommand::Status(sub) => run_status(cli, args, sub, printer),
        MaintainAdvisoryCommand::Check(sub) => run_check(cli, args, sub, printer),
        MaintainAdvisoryCommand::Scan(sub) => run_scan(cli, args, sub, printer).await,
        MaintainAdvisoryCommand::RefreshInventory(sub) => {
            run_refresh_inventory(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::RefreshSnapshot(sub) => {
            run_refresh_snapshot(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::GenerateDisposition(sub) => {
            run_generate_disposition(cli, args, sub, printer).await
        }
        MaintainAdvisoryCommand::VerifyDisposition(sub) => {
            run_verify_disposition(cli, args, sub, printer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_args(jsonl: bool) -> (Cli, MaintainArgs, Printer) {
        let cli = Cli {
            quiet: true,
            ..Cli::default()
        };
        let args = MaintainArgs {
            jsonl,
            screen_reader: false,
            ..MaintainArgs::default()
        };
        let printer = Printer::new(0, true, false);
        (cli, args, printer)
    }

    #[test]
    fn advisory_command_names_and_activity_labels_are_stable() {
        let check_online = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Check(MaintainAdvisoryCheckArgs {
                offline: false,
                today: None,
            }),
        };
        assert_eq!(command_name(&check_online), "advisory-check");
        assert!(activity_label(&check_online).is_some());

        let check_offline = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Check(MaintainAdvisoryCheckArgs {
                offline: true,
                today: None,
            }),
        };
        assert_eq!(activity_label(&check_offline), None);

        let status = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Status(MaintainAdvisoryStatusArgs { today: None }),
        };
        assert_eq!(command_name(&status), "advisory-status");
        assert_eq!(activity_label(&status), None);
    }

    #[test]
    fn advisory_context_wraps_invalid_date_and_operation_failures() -> Result<()> {
        let (cli, args, printer) = test_args(true);
        let ctx = AdvisoryContext::new(&cli, &args, &printer, "advisory-check", "check");

        let bad_date = ctx
            .parse_today(Some("not-a-date"))
            .expect_err("malformed date must return InvalidInvocation completion");
        assert_eq!(bad_date.result.command, "advisory-check");
        assert_eq!(
            bad_date.result.disposition,
            CommandDisposition::InvalidInvocation
        );
        assert_eq!(
            bad_date.result.diagnostics[0].code,
            "maintain.advisory-invalid-date"
        );

        let failed = ctx.operation_failed(
            "maintain.advisory-test-error",
            "boom",
            Some("retry after fixing"),
        )?;
        assert_eq!(
            failed.result.disposition,
            CommandDisposition::OperationFailed
        );
        assert_eq!(failed.result.diagnostics.len(), 1);
        assert_eq!(
            failed.result.diagnostics[0].remediation.as_deref(),
            Some("retry after fixing")
        );
        // JSONL mode must not mark interactiveRendered.
        assert!(
            !failed
                .result
                .data
                .values
                .contains_key("interactiveRendered")
        );
        Ok(())
    }

    #[test]
    fn verify_disposition_wraps_missing_inputs_as_operation_failed_completion() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (cli, args, printer) = test_args(true);
        let sub = MaintainAdvisoryVerifyDispositionArgs {
            plan: dir.path().join("missing-plan.json"),
            sbom: dir.path().join("missing-sbom.json"),
            disposition: dir.path().join("missing-disposition.json"),
        };

        let done = run_verify_disposition(&cli, &args, &sub, &printer)?;
        assert_eq!(done.result.command, "advisory-verify-disposition");
        assert_eq!(done.result.disposition, CommandDisposition::OperationFailed);
        assert_eq!(
            done.result.data.values.get("valid").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            done.result.diagnostics[0].code,
            "maintain.advisory-disposition-invalid"
        );
        Ok(())
    }
}
