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

struct MigrationBatch {
    files: Vec<FileMigrationRecord>,
    pending_writes: Vec<PendingWrite>,
    warnings: Vec<String>,
    diagnostics: Vec<Diagnostic>,
    seen_paths: BTreeSet<String>,
    combined_patch: String,
    has_errors: bool,
    has_unmigrated: bool,
}

impl MigrationBatch {
    fn new(capacity: usize) -> Self {
        Self {
            files: Vec::with_capacity(capacity),
            pending_writes: Vec::new(),
            warnings: Vec::new(),
            diagnostics: Vec::new(),
            seen_paths: BTreeSet::new(),
            combined_patch: String::new(),
            has_errors: false,
            has_unmigrated: false,
        }
    }

    fn record_error(
        &mut self,
        code: &str,
        target: &str,
        path: Option<String>,
        status: FileStatus,
        message: String,
    ) {
        self.has_errors = true;
        let label = path.as_deref().unwrap_or(target);
        self.diagnostics.push(diagnostic(
            code,
            DiagnosticSeverity::Error,
            &format!("{label}: {message}"),
        ));
        self.files.push(error_record(target, path, status, message));
    }

    fn process_target(&mut self, repo_root: &Path, target: &str, options: &MigrateOptions) {
        let resolved = match resolve_target(repo_root, target) {
            Ok(resolved) => resolved,
            Err(error) => {
                self.record_error(
                    "maintain.migrate-target-error",
                    target,
                    None,
                    FileStatus::Error,
                    format!("{error:#}"),
                );
                return;
            }
        };

        if !self.seen_paths.insert(resolved.relative.clone()) {
            return;
        }

        let source = match read_bounded_recipe(&resolved.absolute) {
            Ok(source) => source,
            Err(error) => {
                self.record_error(
                    "maintain.migrate-read-failed",
                    target,
                    Some(resolved.relative),
                    FileStatus::Error,
                    format!("{error:#}"),
                );
                return;
            }
        };

        match inspect_and_migrate(&resolved.relative, &source, options) {
            Ok(InspectionOutcome::AlreadyMigrated { helper }) => {
                self.files.push(FileMigrationRecord {
                    target: target.to_string(),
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
                self.record_migrated(target, resolved, planned, options.mode);
            }
            Ok(InspectionOutcome::Unsupported(reason)) => {
                self.has_unmigrated = true;
                self.record_error(
                    "maintain.migrate-unsupported",
                    target,
                    Some(resolved.relative),
                    FileStatus::Unsupported,
                    reason,
                );
            }
            Err(error) => {
                self.record_error(
                    "maintain.migrate-failed",
                    target,
                    Some(resolved.relative),
                    FileStatus::Error,
                    format!("{error:#}"),
                );
            }
        }
    }

    fn record_migrated(
        &mut self,
        target: &str,
        resolved: super::ResolvedTarget,
        planned: super::PlannedMigration,
        mode: MigrateMode,
    ) {
        self.has_unmigrated = true;
        for warning in &planned.warnings {
            let prefixed = format!("{}: {warning}", resolved.relative);
            self.warnings.push(prefixed.clone());
            self.diagnostics.push(diagnostic(
                "maintain.migrate-warning",
                DiagnosticSeverity::Warning,
                &prefixed,
            ));
        }

        if !planned.patch.is_empty() {
            if !self.combined_patch.is_empty() && !self.combined_patch.ends_with('\n') {
                self.combined_patch.push('\n');
            }
            self.combined_patch.push_str(&planned.patch);
        }

        let file_status = match mode {
            MigrateMode::Preview | MigrateMode::Write => FileStatus::Preview,
            MigrateMode::Check => FileStatus::NeedsMigration,
        };

        let record_index = self.files.len();
        self.files.push(FileMigrationRecord {
            target: target.to_string(),
            path: Some(resolved.relative),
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

        if mode == MigrateMode::Write {
            self.pending_writes.push(PendingWrite {
                abs_path: resolved.absolute,
                formatted_source: planned.formatted_source,
                record_index,
            });
        }
    }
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
    let mut batch = MigrationBatch::new(targets.len());
    for target in targets {
        batch.process_target(repo_root, target, options);
    }

    // In `--write` mode, fail closed on any error/unsupported target without
    // writing partial changes across the batch.
    if options.mode == MigrateMode::Write && !batch.has_errors {
        for write in batch.pending_writes {
            atomic_write_verified(&write.abs_path, &write.formatted_source)?;
            if let Some(record) = batch.files.get_mut(write.record_index) {
                record.status = FileStatus::Migrated;
            }
        }
    }

    let provider = summarize_provider(&batch.files);
    let (status, disposition, next_actions) = finalize_outcome(
        options.mode,
        targets,
        batch.has_errors,
        batch.has_unmigrated,
        &mut batch.diagnostics,
    );

    let report = MigrateReport {
        schema_version: MIGRATE_CLI_SCHEMA,
        command: "migrate",
        mode: options.mode.as_str(),
        status,
        provider,
        files: batch.files,
        patch: batch.combined_patch,
        warnings: batch.warnings,
    };

    Ok((report, disposition, batch.diagnostics, next_actions))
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
