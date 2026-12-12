//! Unit tests for `aos maintain` presentation rendering and label escaping.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::{AdvisoryFinding, AdvisoryKind};
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, MaintainCommandResult, NextAction,
};

use crate::options::{Cli, MaintainArgs};

use super::labels::{escape_multiline, format_advisory_detail_line};
use super::{render, render_human, shell_display};

#[test]
fn shell_display_quotes_spaces_and_single_quotes_safely() {
    assert_eq!(
        shell_display("pkgs/compression/zlib.nix"),
        "pkgs/compression/zlib.nix"
    );
    assert_eq!(shell_display("hello world"), "'hello world'");
    assert_eq!(shell_display("it's"), "'it'\\''s'");
}

#[test]
fn escape_multiline_preserves_newlines_and_bounds_total_length() {
    assert_eq!(escape_multiline("line1\nline2", 64), "line1\nline2");
    let bounded = escape_multiline("abcdefghij\nklmnop", 8);
    assert!(bounded.starts_with("abcdefgh"));
    assert!(!bounded.contains("klmnop"));
}

#[test]
fn format_advisory_detail_line_includes_candidates_and_license_transition() {
    let finding = AdvisoryFinding {
        component: "main".to_string(),
        provider: "repology".to_string(),
        project: "zlib".to_string(),
        kind: AdvisoryKind::LicenseChange,
        current_version: "1.3.1".to_string(),
        candidate_versions: vec!["1.3.2".to_string()],
        current_licenses: vec!["Zlib".to_string()],
        candidate_licenses: vec!["MIT".to_string()],
    };
    let line = format_advisory_detail_line(&finding);
    assert!(line.contains("advisory=license-change"));
    assert!(line.contains("provider=repology"));
    assert!(line.contains("candidates=1.3.2"));
    assert!(line.contains("licenses=Zlib->MIT"));
}

#[test]
fn render_human_handles_standard_and_screen_reader_modes_without_panicking() -> Result<()> {
    let result = MaintainCommandResult {
        schema_version: aos_package_maintenance::MAINTENANCE_CLI_V2.to_string(),
        command: "inspect".to_string(),
        disposition: CommandDisposition::ActionRequired,
        exit_code: CommandDisposition::ActionRequired.exit_code(),
        run_id: None,
        data: CommandData {
            values: BTreeMap::from([("inspectionFocus".to_string(), "failure".to_string())]),
            ..CommandData::default()
        },
        primary_values: Vec::new(),
        diagnostics: vec![
            Diagnostic {
                code: "maintain.warn".to_string(),
                severity: DiagnosticSeverity::Warning,
                summary: "stale cache".to_string(),
                detail: None,
                span: None,
                remediation: None,
            },
            Diagnostic {
                code: "maintain.err".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: "gate failed".to_string(),
                detail: None,
                span: None,
                remediation: None,
            },
        ],
        next_actions: vec![NextAction {
            label: "Retry".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "scan".to_string(),
            ],
            reason: "refresh discovery snapshot".to_string(),
            prerequisites: Vec::new(),
            effect_class: EffectClass::ReadOnly,
            bound_context: None,
        }],
    };

    let quiet_printer = Printer::new(0, true, false);
    render_human(&result, false, &quiet_printer);
    render_human(&result, true, &quiet_printer);

    // interactiveRendered short-circuits render() cleanly.
    let mut rendered_result = result;
    rendered_result
        .data
        .values
        .insert("interactiveRendered".to_string(), "true".to_string());
    let done = CommandCompletion {
        result: rendered_result,
    };
    let cli = Cli {
        json: true,
        quiet: true,
        ..Cli::default()
    };
    let args = MaintainArgs::default();
    render(&cli, &args, &done, &quiet_printer)?;
    Ok(())
}
