//! Option parsing and batch migration orchestration for `aos maintain migrate`.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Result, bail};
use aos_package_maintenance::presentation::{
    CommandDisposition, Diagnostic, DiagnosticSeverity, EffectClass, NextAction,
};

use crate::options::MaintainMigrateArgs;

use super::super::diagnostic;
use super::rewrite::inspect_and_migrate;
use super::target::{atomic_write_verified, read_bounded_recipe, resolve_target};
use super::{
    FileMigrationRecord, FileStatus, InspectionOutcome, MIGRATE_CLI_SCHEMA, MigrateMode,
    MigrateOptions, MigrateReport, PendingWrite, SeriesSpec, summarize_provider,
};

pub(super) fn parse_options(command: &MaintainMigrateArgs) -> Result<MigrateOptions> {
    let mode = if command.write {
        MigrateMode::Write
    } else if command.check {
        MigrateMode::Check
    } else {
        MigrateMode::Preview
    };

    let series = command
        .series
        .as_deref()
        .map(SeriesSpec::parse)
        .transpose()?;

    if let Some(repology) = &command.repology
        && (repology.trim().is_empty()
            || repology
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace()))
    {
        bail!("--repology must be a non-empty project identifier without whitespace");
    }

    Ok(MigrateOptions {
        mode,
        risk: command.risk,
        series,
        repology: command.repology.clone(),
    })
}

pub(super) fn execute_migration(
    repo_root: &Path,
    targets: &[String],
    options: &MigrateOptions,
) -> Result<(
    MigrateReport,
    CommandDisposition,
    Vec<Diagnostic>,
    Vec<NextAction>,
)> {
    let mut files = Vec::with_capacity(targets.len());
    let mut pending_writes = Vec::new();
    let mut all_warnings = Vec::new();
    let mut diagnostics = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut combined_patch = String::new();
    let mut has_errors = false;
    let mut has_unmigrated = false;

    for target in targets {
        let resolved = match resolve_target(repo_root, target) {
            Ok(resolved) => resolved,
            Err(error) => {
                has_errors = true;
                let message = format!("{error:#}");
                diagnostics.push(diagnostic(
                    "maintain.migrate-target-error",
                    DiagnosticSeverity::Error,
                    &format!("{target}: {message}"),
                ));
                files.push(error_record(target, None, FileStatus::Error, message));
                continue;
            }
        };

        if !seen_paths.insert(resolved.relative.clone()) {
            continue;
        }

        let source = match read_bounded_recipe(&resolved.absolute) {
            Ok(source) => source,
            Err(error) => {
                has_errors = true;
                let message = format!("{error:#}");
                diagnostics.push(diagnostic(
                    "maintain.migrate-read-failed",
                    DiagnosticSeverity::Error,
                    &format!("{}: {message}", resolved.relative),
                ));
                files.push(error_record(
                    target,
                    Some(resolved.relative),
                    FileStatus::Error,
                    message,
                ));
                continue;
            }
        };

        match inspect_and_migrate(&resolved.relative, &source, options) {
            Ok(InspectionOutcome::AlreadyMigrated { helper }) => {
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: Some(resolved.relative),
                    status: FileStatus::AlreadyMigrated,
                    helper: Some(helper.as_str().to_string()),
                    provider: None,
                    unit_id: None,
                    version: None,
                    repository: None,
                    warnings: Vec::new(),
                    error: None,
                    patch: None,
                });
            }
            Ok(InspectionOutcome::Migrated(planned)) => {
                has_unmigrated = true;
                for warning in &planned.warnings {
                    let prefixed = format!("{}: {warning}", resolved.relative);
                    all_warnings.push(prefixed.clone());
                    diagnostics.push(diagnostic(
                        "maintain.migrate-warning",
                        DiagnosticSeverity::Warning,
                        &prefixed,
                    ));
                }

                if !planned.patch.is_empty() {
                    if !combined_patch.is_empty() && !combined_patch.ends_with('\n') {
                        combined_patch.push('\n');
                    }
                    combined_patch.push_str(&planned.patch);
                }

                let file_status = match options.mode {
                    MigrateMode::Preview | MigrateMode::Write => FileStatus::Preview,
                    MigrateMode::Check => FileStatus::NeedsMigration,
                };

                let record_index = files.len();
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: Some(resolved.relative.clone()),
                    status: file_status,
                    helper: Some(planned.helper.as_str().to_string()),
                    provider: Some(planned.provider),
                    unit_id: Some(planned.unit_id),
                    version: Some(planned.version),
                    repository: planned.repository,
                    warnings: planned.warnings,
                    error: None,
                    patch: Some(planned.patch),
                });

                if options.mode == MigrateMode::Write {
                    pending_writes.push(PendingWrite {
                        abs_path: resolved.absolute,
                        formatted_source: planned.formatted_source,
                        record_index,
                    });
                }
            }
            Ok(InspectionOutcome::Unsupported(reason)) => {
                has_errors = true;
                has_unmigrated = true;
                diagnostics.push(diagnostic(
                    "maintain.migrate-unsupported",
                    DiagnosticSeverity::Error,
                    &format!("{}: {reason}", resolved.relative),
                ));
                files.push(error_record(
                    target,
                    Some(resolved.relative),
                    FileStatus::Unsupported,
                    reason,
                ));
            }
            Err(error) => {
                has_errors = true;
                let message = format!("{error:#}");
                diagnostics.push(diagnostic(
                    "maintain.migrate-failed",
                    DiagnosticSeverity::Error,
                    &format!("{}: {message}", resolved.relative),
                ));
                files.push(error_record(
                    target,
                    Some(resolved.relative),
                    FileStatus::Error,
                    message,
                ));
            }
        }
    }

    // In `--write` mode, fail closed on any error/unsupported target without
    // writing partial changes across the batch.
    if options.mode == MigrateMode::Write && !has_errors {
        for write in pending_writes {
            atomic_write_verified(&write.abs_path, &write.formatted_source)?;
            if let Some(record) = files.get_mut(write.record_index) {
                record.status = FileStatus::Migrated;
            }
        }
    }

    let provider = summarize_provider(&files);
    let (status, disposition, next_actions) = finalize_outcome(
        options.mode,
        targets,
        has_errors,
        has_unmigrated,
        &mut diagnostics,
    );

    let report = MigrateReport {
        schema_version: MIGRATE_CLI_SCHEMA,
        command: "migrate",
        mode: options.mode.as_str(),
        status,
        provider,
        files,
        patch: combined_patch,
        warnings: all_warnings,
    };

    Ok((report, disposition, diagnostics, next_actions))
}

fn error_record(
    target: &str,
    path: Option<String>,
    status: FileStatus,
    message: String,
) -> FileMigrationRecord {
    FileMigrationRecord {
        target: target.to_string(),
        path,
        status,
        helper: None,
        provider: None,
        unit_id: None,
        version: None,
        repository: None,
        warnings: Vec::new(),
        error: Some(message),
        patch: None,
    }
}

fn finalize_outcome(
    mode: MigrateMode,
    targets: &[String],
    has_errors: bool,
    has_unmigrated: bool,
    diagnostics: &mut Vec<Diagnostic>,
) -> (String, CommandDisposition, Vec<NextAction>) {
    if has_errors {
        return (
            "failed".to_string(),
            CommandDisposition::OperationFailed,
            Vec::new(),
        );
    }

    if !has_unmigrated {
        return (
            "already-migrated".to_string(),
            CommandDisposition::Success,
            Vec::new(),
        );
    }

    match mode {
        MigrateMode::Check => {
            let mut argv = vec![
                "aos".to_string(),
                "maintain".to_string(),
                "migrate".to_string(),
            ];
            argv.extend(targets.iter().cloned());
            argv.push("--write".to_string());
            diagnostics.push(diagnostic(
                "maintain.migrate-check-failed",
                DiagnosticSeverity::Error,
                "One or more targets are not yet migrated to mkUpstream/mkGithubUpstream",
            ));
            (
                "needs-migration".to_string(),
                CommandDisposition::ActionRequired,
                vec![NextAction {
                    label: "Write generated upstream contracts".to_string(),
                    argv,
                    reason: "checked targets still use legacy fetchurl declarations".to_string(),
                    prerequisites: vec!["review the preview diff".to_string()],
                    effect_class: EffectClass::LocalMutation,
                    bound_context: None,
                }],
            )
        }
        MigrateMode::Preview => {
            let mut argv = vec![
                "aos".to_string(),
                "maintain".to_string(),
                "migrate".to_string(),
            ];
            argv.extend(targets.iter().cloned());
            argv.push("--write".to_string());
            (
                "preview".to_string(),
                CommandDisposition::Success,
                vec![NextAction {
                    label: "Apply the migration to disk".to_string(),
                    argv,
                    reason: "preview mode does not modify package recipes".to_string(),
                    prerequisites: vec![
                        "verify the generated discovery provider and URL templates".to_string(),
                    ],
                    effect_class: EffectClass::LocalMutation,
                    bound_context: None,
                }],
            )
        }
        MigrateMode::Write => (
            "migrated".to_string(),
            CommandDisposition::Success,
            vec![NextAction {
                label: "Validate the updated maintenance inventory".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "inventory".to_string(),
                    "--check".to_string(),
                ],
                reason: "verify fixed-output derivation associations and contract schema"
                    .to_string(),
                prerequisites: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                bound_context: None,
            }],
        ),
    }
}
