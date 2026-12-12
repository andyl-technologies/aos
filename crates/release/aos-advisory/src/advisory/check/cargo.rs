//! `cargo-deny` JSONL report parsing, disposition matching, and unused-exception enforcement.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use aos_fs::RegularReadOptions;
use serde_json::Value;

use super::CheckAccumulator;

/// Upper bound on `cargo-deny -f json` JSONL report files loaded into memory.
const MAX_CARGO_DENY_REPORT_BYTES: usize = 32 * 1024 * 1024;

/// Evaluates `cargo-deny` JSONL reports against active exceptions and, when all
/// inputs are valid, verifies that no active exception is unused.
pub(super) fn evaluate_cargo_reports(
    cargo_reports: &[PathBuf],
    active_exception_pairs: &BTreeSet<(String, String)>,
    applicable_native_findings: &BTreeSet<(String, String)>,
    check_unused_exceptions: bool,
    acc: &mut CheckAccumulator,
) {
    match parse_cargo_deny_reports(cargo_reports) {
        Ok(cargo_findings) => {
            let undisposed_cargo: Vec<String> = cargo_findings
                .difference(active_exception_pairs)
                .map(|(id, component)| format!("{id} for {component}"))
                .collect();
            if undisposed_cargo.is_empty() {
                acc.record_pass(
                    "cargo-advisories",
                    format!(
                        "{} cargo-deny reports checked ({} findings)",
                        cargo_reports.len(),
                        cargo_findings.len()
                    ),
                );
            } else {
                acc.record_failure(
                    "cargo-advisories",
                    "advisory.cargo-finding-undisposed",
                    format!(
                        "findings lack active dispositions: {}",
                        undisposed_cargo.join(", ")
                    ),
                    "Upgrade the affected Rust dependency or add a bounded exception to security/advisories/exceptions.json",
                );
            }

            if check_unused_exceptions {
                let recognized: BTreeSet<(String, String)> = applicable_native_findings
                    .union(&cargo_findings)
                    .cloned()
                    .collect();
                let unused: Vec<String> = active_exception_pairs
                    .difference(&recognized)
                    .map(|(id, component)| format!("{id} for {component}"))
                    .collect();
                if unused.is_empty() {
                    acc.record_pass(
                        "unused-exceptions",
                        format!(
                            "all {} active exceptions match a current finding",
                            active_exception_pairs.len()
                        ),
                    );
                } else {
                    acc.record_failure(
                        "unused-exceptions",
                        "advisory.exception-unused",
                        format!(
                            "dispositions do not match a current finding: {}",
                            unused.join(", ")
                        ),
                        "Remove resolved or unused entries from security/advisories/exceptions.json",
                    );
                }
            }
        }
        Err(error) => {
            acc.record_failure(
                "cargo-advisories",
                "advisory.cargo-report-error",
                format!("{error:#}"),
                "Inspect cargo-deny JSON output and fix scanner or configuration errors",
            );
        }
    }
}

/// Parses one or more `cargo-deny -f json check advisories` JSONL report files
/// and returns deduplicated `(advisory_id, "crate@version")` findings.
///
/// # Errors
///
/// Returns an error if any report cannot be read, contains malformed JSON,
/// emits an `ERROR`-level log entry, emits a non-advisory diagnostic with
/// `severity == "error"`, or contains incomplete advisory/package graph fields.
pub fn parse_cargo_deny_reports(reports: &[PathBuf]) -> Result<BTreeSet<(String, String)>> {
    let mut findings = BTreeSet::new();
    for report in reports {
        let source = aos_fs::read_regular_to_string(
            report,
            RegularReadOptions::nofollow(MAX_CARGO_DENY_REPORT_BYTES),
        )
        .with_context(|| format!("cannot read cargo-deny report {}", report.display()))?;
        let label = report.display().to_string();
        let report_findings = parse_cargo_deny_jsonl(&source, &label)?;
        findings.extend(report_findings);
    }
    Ok(findings)
}

/// Parses a single `cargo-deny -f json` JSONL stream into `(advisory_id, "crate@version")` pairs.
///
/// # Errors
///
/// Returns an error on malformed JSON lines, `ERROR`-level scanner logs,
/// non-advisory error diagnostics, or missing advisory/package graph metadata.
pub fn parse_cargo_deny_jsonl(
    source: &str,
    report_label: &str,
) -> Result<BTreeSet<(String, String)>> {
    let mut findings = BTreeSet::new();
    for (idx, line) in source.lines().enumerate() {
        let line_number = idx + 1;
        let value: Value = serde_json::from_str(line).with_context(|| {
            format!("{report_label}:{line_number} is not a cargo-deny JSON diagnostic")
        })?;
        let Some(diagnostic) = value.as_object() else {
            bail!("{report_label}:{line_number} is not a JSON object");
        };

        let event_type = diagnostic.get("type").and_then(Value::as_str);
        if event_type == Some("log") {
            if let Some(fields) = diagnostic.get("fields").and_then(Value::as_object)
                && fields.get("level").and_then(Value::as_str) == Some("ERROR")
            {
                let message = fields
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("cargo-deny failed");
                bail!("{report_label}:{line_number}: {message}");
            }
            continue;
        }
        if event_type != Some("diagnostic") {
            continue;
        }

        let Some(fields) = diagnostic.get("fields").and_then(Value::as_object) else {
            bail!("{report_label}:{line_number} has invalid diagnostic fields");
        };
        let code = fields.get("code").and_then(Value::as_str);
        if !matches!(code, Some("vulnerability" | "unsound" | "notice")) {
            if fields.get("severity").and_then(Value::as_str) == Some("error") {
                let message = fields
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("cargo-deny failed");
                let code_display = code.unwrap_or("unknown");
                bail!("{report_label}:{line_number}: cargo-deny {code_display}: {message}");
            }
            continue;
        }

        let Some(advisory) = fields.get("advisory").and_then(Value::as_object) else {
            bail!("{report_label}:{line_number} has incomplete advisory fields");
        };
        let Some(graphs) = fields.get("graphs").and_then(Value::as_array) else {
            bail!("{report_label}:{line_number} has incomplete advisory fields");
        };
        let advisory_id = require_non_empty_json_string(
            advisory,
            "id",
            &format!("{report_label}:{line_number} advisory"),
        )?;
        if graphs.is_empty() {
            bail!("{report_label}:{line_number} advisory has no package graph");
        }
        for graph in graphs {
            let Some(package) = graph
                .as_object()
                .and_then(|entry| entry.get("Krate"))
                .and_then(Value::as_object)
            else {
                bail!("{report_label}:{line_number} has invalid package graph");
            };
            let name = require_non_empty_json_string(
                package,
                "name",
                &format!("{report_label}:{line_number} package"),
            )?;
            let version = require_non_empty_json_string(
                package,
                "version",
                &format!("{report_label}:{line_number} package"),
            )?;
            findings.insert((advisory_id.to_string(), format!("{name}@{version}")));
        }
    }
    Ok(findings)
}

fn require_non_empty_json_string<'a>(
    object: &'a serde_json::Map<String, Value>,
    field: &str,
    context: &str,
) -> Result<&'a str> {
    let Some(value) = object.get(field).and_then(Value::as_str) else {
        bail!("{context}.{field} must be a non-empty string");
    };
    if value.trim().is_empty() {
        bail!("{context}.{field} must be a non-empty string");
    }
    Ok(value)
}
