//! Human, JSON, and JSONL presentation for `aos maintain` command completions.
//!
//! Splits section rendering ([`sections`]) and enum/label formatting
//! ([`labels`]) so each presentation concern stays concise and self-contained.

mod labels;
mod sections;
#[cfg(test)]
mod tests;

use std::io::Write as _;
use std::sync::atomic::Ordering;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, DiagnosticSeverity, MaintainCommandResult,
    escape_terminal,
};

use crate::options::{Cli, MaintainArgs, MaintainCommand};

use super::{LAST_STREAM_SEQUENCE, StreamEnvelope, write_json};

#[cfg(test)]
pub(super) use self::labels::format_advisory_detail_line;
pub(super) use self::labels::{
    agent_result_disposition_name, risk_name, run_state_name, run_until_name, shell_display,
};

/// Renders exactly one typed completion at the process boundary.
///
/// # Errors
///
/// Returns an error when JSON serialization or writing the selected output
/// stream fails.
pub fn render(
    cli: &Cli,
    args: &MaintainArgs,
    completion: &CommandCompletion,
    printer: &Printer,
) -> Result<()> {
    if completion
        .result
        .data
        .values
        .get("interactiveRendered")
        .is_some_and(|value| value == "true")
    {
        return Ok(());
    }
    if matches!(args.command, Some(MaintainCommand::Diff(ref command)) if command.patch)
        && let Some(patch) = completion.result.data.patch.as_deref()
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(patch.as_bytes())?;
        return Ok(());
    }
    if cli.json {
        write_json(&completion.result)?;
        return Ok(());
    }
    if args.jsonl {
        let stream_sequence = LAST_STREAM_SEQUENCE.load(Ordering::SeqCst) + 1;
        write_json(&StreamEnvelope {
            schema_version: "aos.maintain.stream/v1",
            stream_sequence,
            event_type: "result",
            result: &completion.result,
        })?;
        return Ok(());
    }

    render_human(&completion.result, args.screen_reader, printer);
    let mut stdout = std::io::stdout().lock();
    for value in &completion.result.primary_values {
        writeln!(stdout, "{}", value.value)?;
    }
    Ok(())
}

pub(super) fn render_human(result: &MaintainCommandResult, screen_reader: bool, printer: &Printer) {
    render_summary_header(result, screen_reader, printer);
    sections::render_inventory_section(result, printer);
    sections::render_discovery_section(result, printer);
    sections::render_plan_section(result, printer);
    sections::render_run_and_diff_sections(result, printer);
    sections::render_gates_and_logs_sections(result, printer);
    sections::render_runs_and_patch_sections(result, printer);
    sections::render_repair_and_pr_sections(result, printer);
    render_diagnostics_and_actions(result, printer);
}

fn render_summary_header(result: &MaintainCommandResult, screen_reader: bool, printer: &Printer) {
    let title = if screen_reader {
        "AOS package maintenance"
    } else {
        "AOS Package Maintenance"
    };
    printer.header(title);
    printer.kv("Command", &result.command);
    printer.kv("Disposition", labels::disposition_name(result.disposition));
    match result.disposition {
        CommandDisposition::Success | CommandDisposition::NoChange => {
            printer.success(if screen_reader {
                "Complete"
            } else {
                "✓ Complete"
            });
        }
        CommandDisposition::ActionRequired
        | CommandDisposition::UpstreamUnknown
        | CommandDisposition::Stale => {
            printer.warning(if screen_reader {
                "Maintainer action required"
            } else {
                "◆ Maintainer action required"
            });
        }
        _ => {}
    }
}

fn render_diagnostics_and_actions(result: &MaintainCommandResult, printer: &Printer) {
    for diagnostic in &result.diagnostics {
        let message = format!(
            "{}: {}",
            diagnostic.code,
            escape_terminal(&diagnostic.summary, 4096)
        );
        match diagnostic.severity {
            DiagnosticSeverity::Warning => printer.warning(&message),
            DiagnosticSeverity::Error => printer.error(&message),
        }
    }
    if !result.next_actions.is_empty() {
        printer.plain("");
        printer.header("Next actions");
        for (index, action) in result.next_actions.iter().enumerate() {
            printer.plain(&format!(
                "{}. {}",
                index + 1,
                action
                    .argv
                    .iter()
                    .map(|argument| shell_display(argument))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            printer.plain(&format!("   {}", escape_terminal(&action.reason, 1024)));
        }
    }
}
