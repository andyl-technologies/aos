//! AST-driven migration from legacy `fetchurl` recipes to `mkUpstream` / `mkGithubUpstream`.
//!
//! `aos maintain migrate` inspects legacy package definitions under `pkgs/` using
//! `rnix`, extracts their literal `version`, `urls`, and SRI `hash`, generates a
//! validated `mkGithubUpstream` or `mkUpstream` contract, updates the top-level
//! parameter list and `mkDerivation` arguments, formats the result with embedded
//! `alejandra`, and verifies a clean `rnix` syntax round-trip before writing.

mod ast;
mod classify;
mod render;
mod rewrite;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction,
};
use ignore::WalkBuilder;
use serde::Serialize;

use crate::cli::{Cli, MaintainArgs, MaintainMigrateArgs, MaintainMigrateRisk};

use super::{completion, diagnostic, write_json};

use self::render::render_human;
use self::rewrite::inspect_and_migrate;

const MIGRATE_CLI_SCHEMA: &str = "aos.maintain.migrate/v1";
const MAX_RECIPE_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const UNSUPPORTED_FETCHERS: &[&str] = &[
    "fetchBazelDeps",
    "fetchCargoDeps",
    "fetchCargoVendor",
    "fetchGoModules",
    "fetchNpmDeps",
];
pub(super) const GITHUB_REDIRECT_HOSTS: &[&str] = &[
    "codeload.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
pub(super) const ARCHIVE_SUFFIXES: &[&str] = &[".tar.gz", ".tar.xz", ".tar.bz2", ".tgz", ".zip"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MigrateMode {
    Preview,
    Write,
    Check,
}

impl MigrateMode {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Write => "write",
            Self::Check => "check",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HelperKind {
    MkUpstream,
    MkGithubUpstream,
}

impl HelperKind {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::MkUpstream => "mkUpstream",
            Self::MkGithubUpstream => "mkGithubUpstream",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum FileStatus {
    Preview,
    Migrated,
    AlreadyMigrated,
    NeedsMigration,
    Unsupported,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SeriesSpec {
    pub(super) major: u64,
    pub(super) minor: Option<u64>,
}

impl SeriesSpec {
    fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("--series must not be empty");
        }
        let mut parts = trimmed.split('.');
        let major_raw = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("--series must start with a major version integer"))?;
        let major: u64 = major_raw
            .parse()
            .with_context(|| format!("invalid major version in --series {raw:?}"))?;
        let minor = match (parts.next(), parts.next()) {
            (None, _) => None,
            (Some(minor_raw), None) => Some(
                minor_raw
                    .parse::<u64>()
                    .with_context(|| format!("invalid minor version in --series {raw:?}"))?,
            ),
            (Some(_), Some(_)) => {
                bail!("--series accepts only MAJOR or MAJOR.MINOR (got {raw:?})")
            }
        };
        Ok(Self { major, minor })
    }

    fn stream_label(self) -> String {
        match self.minor {
            Some(minor) => format!("{}.{minor}", self.major),
            None => self.major.to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct MigrateOptions {
    pub(super) mode: MigrateMode,
    pub(super) risk: Option<MaintainMigrateRisk>,
    pub(super) series: Option<SeriesSpec>,
    pub(super) repology: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MigrateReport {
    pub(super) schema_version: &'static str,
    pub(super) command: &'static str,
    pub(super) mode: &'static str,
    pub(super) status: String,
    pub(super) provider: Option<String>,
    pub(super) files: Vec<FileMigrationRecord>,
    pub(super) patch: String,
    pub(super) warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct FileMigrationRecord {
    pub(super) target: String,
    pub(super) path: Option<String>,
    pub(super) status: FileStatus,
    pub(super) helper: Option<String>,
    pub(super) provider: Option<String>,
    pub(super) unit_id: Option<String>,
    pub(super) version: Option<String>,
    pub(super) repository: Option<String>,
    pub(super) warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) patch: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum SegmentPart {
    Literal(String),
    ComparisonVersion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum TemplateSegment {
    Literal(String),
    Parts(Vec<SegmentPart>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ParsedUrlTemplate {
    pub(super) authority: String,
    pub(super) path: Vec<TemplateSegment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum DiscoverySpec {
    GithubReleases {
        repository: String,
        tag_prefix: String,
    },
    GithubTags {
        repository: String,
        tag_prefix: String,
    },
    GoReleases,
}

impl DiscoverySpec {
    pub(super) const fn provider_name(&self) -> &'static str {
        match self {
            Self::GithubReleases { .. } => "github-releases",
            Self::GithubTags { .. } => "github-tags",
            Self::GoReleases => "go-releases",
        }
    }

    fn repository(&self) -> Option<&str> {
        match self {
            Self::GithubReleases { repository, .. } | Self::GithubTags { repository, .. } => {
                Some(repository.as_str())
            }
            Self::GoReleases => None,
        }
    }

    fn upstream_id(&self, version: &str) -> String {
        match self {
            Self::GithubReleases { tag_prefix, .. } | Self::GithubTags { tag_prefix, .. } => {
                format!("{tag_prefix}{version}")
            }
            Self::GoReleases => format!("go{version}"),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct KnownUpstreamHint {
    pub(super) discovery: DiscoverySpec,
    pub(super) repology: &'static str,
    pub(super) default_risk: MaintainMigrateRisk,
}

#[derive(Clone, Debug)]
pub(super) struct PlannedMigration {
    pub(super) helper: HelperKind,
    pub(super) provider: String,
    pub(super) unit_id: String,
    pub(super) version: String,
    pub(super) repository: Option<String>,
    pub(super) formatted_source: String,
    pub(super) patch: String,
    pub(super) warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) enum InspectionOutcome {
    AlreadyMigrated { helper: HelperKind },
    Migrated(PlannedMigration),
    Unsupported(String),
}

pub(super) struct PendingWrite {
    pub(super) abs_path: PathBuf,
    pub(super) formatted_source: String,
    pub(super) record_index: usize,
}

/// Dispatches `aos maintain migrate`.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// maintenance completion or when serializing JSON output to stdout fails.
pub(super) fn run(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainMigrateArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let options = match parse_options(command) {
        Ok(options) => options,
        Err(error) => {
            return completion(
                "migrate",
                CommandDisposition::InvalidInvocation,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.migrate-invalid-options",
                    DiagnosticSeverity::Error,
                    &format!("{error:#}"),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let repo_root = match NixRunner::find_project_root() {
        Ok(root) => root,
        Err(error) => {
            return completion(
                "migrate",
                CommandDisposition::OperationFailed,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.migrate-repo-not-found",
                    DiagnosticSeverity::Error,
                    &format!("{error:#}"),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let (report, disposition, diagnostics, next_actions) =
        execute_migration(&repo_root, &command.targets, &options)?;

    let mut values = BTreeMap::new();
    values.insert("mode".to_string(), report.mode.to_string());
    values.insert("status".to_string(), report.status.clone());
    values.insert("fileCount".to_string(), report.files.len().to_string());
    if let Some(provider) = &report.provider {
        values.insert("provider".to_string(), provider.clone());
    }
    values.insert(
        "warningCount".to_string(),
        report.warnings.len().to_string(),
    );

    if cli.json {
        write_json(&report)?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_human(&report, args.screen_reader, printer);
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }

    let (status, no_change) = if report.status == "already-migrated" {
        (Some("no_change".to_string()), Some(true))
    } else {
        (Some(report.status.clone()), None)
    };

    completion(
        "migrate",
        disposition,
        CommandData {
            values,
            status,
            no_change,
            patch: (!report.patch.is_empty()).then_some(report.patch),
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        next_actions,
    )
}

fn parse_options(command: &MaintainMigrateArgs) -> Result<MigrateOptions> {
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

fn execute_migration(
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
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: None,
                    status: FileStatus::Error,
                    helper: None,
                    provider: None,
                    unit_id: None,
                    version: None,
                    repository: None,
                    warnings: Vec::new(),
                    error: Some(message),
                    patch: None,
                });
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
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: Some(resolved.relative),
                    status: FileStatus::Error,
                    helper: None,
                    provider: None,
                    unit_id: None,
                    version: None,
                    repository: None,
                    warnings: Vec::new(),
                    error: Some(message),
                    patch: None,
                });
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
                    MigrateMode::Preview => FileStatus::Preview,
                    MigrateMode::Write => FileStatus::Preview,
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
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: Some(resolved.relative),
                    status: FileStatus::Unsupported,
                    helper: None,
                    provider: None,
                    unit_id: None,
                    version: None,
                    repository: None,
                    warnings: Vec::new(),
                    error: Some(reason),
                    patch: None,
                });
            }
            Err(error) => {
                has_errors = true;
                let message = format!("{error:#}");
                diagnostics.push(diagnostic(
                    "maintain.migrate-failed",
                    DiagnosticSeverity::Error,
                    &format!("{}: {message}", resolved.relative),
                ));
                files.push(FileMigrationRecord {
                    target: target.clone(),
                    path: Some(resolved.relative),
                    status: FileStatus::Error,
                    helper: None,
                    provider: None,
                    unit_id: None,
                    version: None,
                    repository: None,
                    warnings: Vec::new(),
                    error: Some(message),
                    patch: None,
                });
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
    let (status, disposition, next_actions) = match options.mode {
        MigrateMode::Check => {
            if has_errors {
                (
                    "failed".to_string(),
                    CommandDisposition::OperationFailed,
                    Vec::new(),
                )
            } else if has_unmigrated {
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
                        reason: "checked targets still use legacy fetchurl declarations"
                            .to_string(),
                        prerequisites: vec!["review the preview diff".to_string()],
                        effect_class: EffectClass::LocalMutation,
                        bound_context: None,
                    }],
                )
            } else {
                (
                    "already-migrated".to_string(),
                    CommandDisposition::Success,
                    Vec::new(),
                )
            }
        }
        MigrateMode::Preview => {
            if has_errors {
                (
                    "failed".to_string(),
                    CommandDisposition::OperationFailed,
                    Vec::new(),
                )
            } else if !has_unmigrated {
                (
                    "already-migrated".to_string(),
                    CommandDisposition::Success,
                    Vec::new(),
                )
            } else {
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
        }
        MigrateMode::Write => {
            if has_errors {
                (
                    "failed".to_string(),
                    CommandDisposition::OperationFailed,
                    Vec::new(),
                )
            } else if !has_unmigrated {
                (
                    "already-migrated".to_string(),
                    CommandDisposition::Success,
                    Vec::new(),
                )
            } else {
                (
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
                )
            }
        }
    };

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

pub(super) struct ResolvedTarget {
    pub(super) relative: String,
    pub(super) absolute: PathBuf,
}

fn resolve_target(repo_root: &Path, target: &str) -> Result<ResolvedTarget> {
    if target.is_empty() {
        bail!("migration target must not be empty");
    }

    let canonical_root = repo_root
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo_root.display()))?;

    let is_path = target.ends_with(".nix") || target.contains('/');
    if is_path {
        let raw_path = Path::new(target);
        if raw_path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            bail!("target path must not contain parent traversal: {target:?}");
        }
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            canonical_root.join(raw_path)
        };
        if !candidate.is_file() {
            bail!("recipe file not found: {target}");
        }
        let canonical_file = candidate
            .canonicalize()
            .with_context(|| format!("canonicalizing recipe path {}", candidate.display()))?;
        let rel = canonical_file
            .strip_prefix(&canonical_root)
            .map_err(|_| anyhow::anyhow!("target path escapes repository root: {target}"))?;
        let relative = path_to_posix(rel)?;
        return Ok(ResolvedTarget {
            relative,
            absolute: canonical_file,
        });
    }

    if !target
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'+'))
    {
        bail!("invalid package attribute name: {target:?}");
    }

    let pkgs_dir = canonical_root.join("pkgs");
    if !pkgs_dir.is_dir() {
        bail!("repository lacks pkgs/ directory at {}", pkgs_dir.display());
    }

    let expected_name = format!("{target}.nix");
    let mut matches = Vec::new();
    for entry in WalkBuilder::new(&pkgs_dir)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false)
        .build()
    {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(rel_under_pkgs) = path.strip_prefix(&pkgs_dir) else {
            continue;
        };
        // Mirror pkgs/default.nix discovery rules: ignore `_`-prefixed helpers
        // and nested `default.nix`.
        if rel_under_pkgs.components().any(|component| {
            component
                .as_os_str()
                .to_str()
                .is_some_and(|name| name.starts_with('_'))
        }) {
            continue;
        }
        if path.file_name().and_then(|name| name.to_str()) == Some(expected_name.as_str()) {
            let rel = path
                .strip_prefix(&canonical_root)
                .map_err(|_| anyhow::anyhow!("matched recipe escaped repository root"))?;
            matches.push(ResolvedTarget {
                relative: path_to_posix(rel)?,
                absolute: path.to_path_buf(),
            });
        }
    }

    matches.sort_by(|left, right| left.relative.cmp(&right.relative));
    match matches.len() {
        0 => bail!("no package recipe found for attribute {target:?} under pkgs/"),
        1 => matches
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("matched recipe disappeared")),
        _ => {
            let paths = matches
                .iter()
                .map(|item| item.relative.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            bail!("package attribute {target:?} matches multiple recipes: {paths}")
        }
    }
}

fn path_to_posix(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(segment) => {
                let text = segment
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path segment"))?;
                parts.push(text);
            }
            Component::CurDir => {}
            _ => bail!("non-normalized relative path: {}", path.display()),
        }
    }
    Ok(parts.join("/"))
}

fn read_bounded_recipe(path: &Path) -> Result<String> {
    let metadata =
        fs::metadata(path).with_context(|| format!("reading metadata for {}", path.display()))?;
    if metadata.len() > MAX_RECIPE_BYTES {
        bail!(
            "recipe {} exceeds {MAX_RECIPE_BYTES}-byte safety bound",
            path.display()
        );
    }
    fs::read_to_string(path).with_context(|| format!("reading recipe {}", path.display()))
}

fn atomic_write_verified(path: &Path, formatted_source: &str) -> Result<()> {
    let reparsed = rnix::parse(formatted_source);
    if !reparsed.errors().is_empty() {
        bail!(
            "generated Nix for {} failed syntax round-trip verification",
            path.display()
        );
    }

    let original_mode = fs::metadata(path)
        .with_context(|| format!("reading permissions for {}", path.display()))?
        .permissions()
        .mode();
    aos_fs::write_atomic(
        path,
        formatted_source.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(original_mode & 0o7777),
    )
    .with_context(|| format!("atomically replacing {}", path.display()))?;
    Ok(())
}

/// Inspects one Nix package recipe and generates its migrated `mkUpstream` or
/// `mkGithubUpstream` representation without touching the filesystem.

pub(super) const fn risk_name(risk: MaintainMigrateRisk) -> &'static str {
    match risk {
        MaintainMigrateRisk::Low => "low",
        MaintainMigrateRisk::Normal => "normal",
        MaintainMigrateRisk::High => "high",
        MaintainMigrateRisk::Critical => "critical",
    }
}

fn summarize_provider(files: &[FileMigrationRecord]) -> Option<String> {
    let providers = files
        .iter()
        .filter_map(|file| file.provider.as_deref())
        .collect::<BTreeSet<_>>();
    match providers.len() {
        0 => None,
        1 => providers.into_iter().next().map(str::to_string),
        _ => Some("mixed".to_string()),
    }
}

/// Computes a standard unified diff with 3 lines of surrounding context.

#[cfg(test)]
mod tests {
    use super::*;

    fn default_options(mode: MigrateMode) -> MigrateOptions {
        MigrateOptions {
            mode,
            risk: None,
            series: None,
            repology: None,
        }
    }

    fn create_temp_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("pkgs/tools")).expect("pkgs/tools");
        fs::create_dir_all(dir.path().join("pkgs/security")).expect("pkgs/security");
        fs::write(dir.path().join("flake.nix"), "{ }\n").expect("flake.nix");
        dir
    }

    #[test]
    fn migrates_github_release_url_to_mk_github_upstream() -> Result<()> {
        let recipe = r#"##! demo — Demo CLI tool
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "1.8.2";
in
  mkDerivation {
    pname = "demo";
    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://github.com/example/demo/releases/download/demo-${version}/demo-${version}.tar.gz"
      ];
      hash = "sha256-cbjW6PX+gfbG0NEQ44kiUfbOdu0JWr0xXibm4Rk6868=";
    };

    buildDeps = [gnumake];
  }
"#;
        let outcome = inspect_and_migrate(
            "pkgs/tools/demo.nix",
            recipe,
            &MigrateOptions {
                mode: MigrateMode::Preview,
                risk: Some(MaintainMigrateRisk::High),
                series: None,
                repology: Some("demo-tool".to_string()),
            },
        )?;

        let InspectionOutcome::Migrated(planned) = outcome else {
            panic!("expected successful migration, got {outcome:?}");
        };
        assert_eq!(planned.helper, HelperKind::MkGithubUpstream);
        assert_eq!(planned.provider, "github-releases");
        assert_eq!(planned.unit_id, "demo-1");
        assert_eq!(planned.version, "1.8.2");
        assert_eq!(planned.repository.as_deref(), Some("example/demo"));
        assert!(planned.warnings.is_empty());

        let out = &planned.formatted_source;
        assert!(out.contains("mkGithubUpstream,"));
        assert!(!out.contains("fetchurl"));
        assert!(out.contains("upstream = mkGithubUpstream {"));
        assert!(out.contains("upstreamId = \"demo-1.8.2\";"));
        assert!(out.contains("tagPrefix = \"demo-\";"));
        assert!(out.contains("repology = \"demo-tool\";"));
        assert!(out.contains("riskFloor = \"high\";"));
        assert!(out.contains("version = \"=${version}\";"));
        assert!(out.contains("src = upstream.components.main.sources.source;"));
        assert!(out.contains("update = upstream.update;"));
        assert!(planned.patch.contains("--- a/pkgs/tools/demo.nix"));
        assert!(planned.patch.contains("+++ b/pkgs/tools/demo.nix"));
        Ok(())
    }

    #[test]
    fn migrates_github_tag_archive_url_to_mk_github_upstream() -> Result<()> {
        let recipe = r#"##! audit — Linux audit userspace
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "4.2.1";
in
  mkDerivation {
    pname = "audit";
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/linux-audit/audit-userspace/archive/refs/tags/v${version}.tar.gz"
      ];
      hash = "sha256-QodtGV7i3tGeX3LXZkCW7uMUkoqjatNGcZulslgY/IQ=";
    };

    buildDeps = [gnumake];
  }
"#;
        let outcome = inspect_and_migrate(
            "pkgs/security/audit.nix",
            recipe,
            &default_options(MigrateMode::Preview),
        )?;

        let InspectionOutcome::Migrated(planned) = outcome else {
            panic!("expected successful migration, got {outcome:?}");
        };
        assert_eq!(planned.helper, HelperKind::MkGithubUpstream);
        assert_eq!(planned.provider, "github-tags");
        assert_eq!(
            planned.repository.as_deref(),
            Some("linux-audit/audit-userspace")
        );
        assert!(
            planned
                .formatted_source
                .contains("provider = \"github-tags\";")
        );
        assert!(planned.formatted_source.contains("tagPrefix = \"v\";"));
        assert!(
            planned
                .formatted_source
                .contains("upstreamId = \"v4.2.1\";")
        );
        assert!(planned.formatted_source.contains("riskFloor = \"high\";"));
        assert!(planned.formatted_source.contains("\"archive\""));
        assert!(planned.formatted_source.contains("\"refs\""));
        assert!(planned.formatted_source.contains("\"tags\""));
        Ok(())
    }

    #[test]
    fn migrates_generic_https_tarball_to_mk_upstream() -> Result<()> {
        let openssl_recipe = r#"##! OpenSSL — TLS and cryptography library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "4.0.3";
in
  mkDerivation {
    pname = "openssl";
    inherit version;

    src = fetchurl {
      urls = [
        "https://www.openssl.org/source/openssl-${version}.tar.gz"
      ];
      hash = "sha256-MltcgGFnwTtAsf/q3+AkgZfADszEzxI+weKNLS/SFtk=";
    };

    buildDeps = [gnumake];
  }
"#;
        let outcome = inspect_and_migrate(
            "pkgs/security/openssl.nix",
            openssl_recipe,
            &default_options(MigrateMode::Preview),
        )?;

        let InspectionOutcome::Migrated(planned) = outcome else {
            panic!("expected successful migration, got {outcome:?}");
        };
        assert_eq!(planned.helper, HelperKind::MkUpstream);
        assert_eq!(planned.provider, "github-releases");
        assert_eq!(planned.unit_id, "openssl-4");
        assert_eq!(planned.repository.as_deref(), Some("openssl/openssl"));
        assert!(planned.warnings.is_empty());

        let out = &planned.formatted_source;
        assert!(out.contains("mkUpstream,"));
        assert!(out.contains("schema = \"aos.package-update/v1\";"));
        assert!(out.contains("currentVersion = \"4.0.3\";"));
        assert!(out.contains("upstreamId = \"openssl-4.0.3\";"));
        assert!(out.contains("repository = \"openssl/openssl\";"));
        assert!(out.contains("advisors.repology.project = \"openssl\";"));
        assert!(out.contains("authority = \"www.openssl.org\";"));
        assert!(out.contains("riskFloor = \"critical\";"));
        assert!(out.contains("update = upstream.forPackage {member = \"openssl\";};"));

        // Unknown non-GitHub tarball emits structured placeholder + warning.
        let unknown_recipe = r#"{
  mkDerivation,
  fetchurl,
}:
mkDerivation {
  pname = "widget";
  version = "2.4.0";
  src = fetchurl {
    urls = ["https://downloads.example.org/releases/widget-${version}.tar.xz"];
    hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
  };
}
"#;
        let unknown = inspect_and_migrate(
            "pkgs/tools/widget.nix",
            unknown_recipe,
            &MigrateOptions {
                mode: MigrateMode::Preview,
                risk: None,
                series: Some(SeriesSpec::parse("2.4")?),
                repology: Some("widget-pkg".to_string()),
            },
        )?;
        let InspectionOutcome::Migrated(unknown_plan) = unknown else {
            panic!("expected migration with warning, got {unknown:?}");
        };
        assert_eq!(unknown_plan.helper, HelperKind::MkUpstream);
        assert_eq!(unknown_plan.unit_id, "widget-2.4");
        assert!(!unknown_plan.warnings.is_empty());
        assert!(
            unknown_plan
                .formatted_source
                .contains("advisors.repology.project = \"widget-pkg\";")
        );
        assert!(unknown_plan.formatted_source.contains("minor = 4;"));
        assert!(unknown_plan.formatted_source.contains("inherit version;"));
        Ok(())
    }

    #[test]
    fn reports_already_migrated_for_mk_upstream_and_mk_github_upstream() -> Result<()> {
        let gh_recipe = r#"{ mkDerivation, mkGithubUpstream }: let
  upstream = mkGithubUpstream { unitId = "demo-1"; };
in mkDerivation { pname = "demo"; version = upstream.version; }
"#;
        let full_recipe = r#"{ mkDerivation, mkUpstream }: let
  upstream = mkUpstream { unitId = "demo-1"; };
in mkDerivation { pname = "demo"; version = upstream.version; }
"#;
        assert!(matches!(
            inspect_and_migrate(
                "pkgs/tools/demo.nix",
                gh_recipe,
                &default_options(MigrateMode::Preview)
            )?,
            InspectionOutcome::AlreadyMigrated {
                helper: HelperKind::MkGithubUpstream
            }
        ));
        assert!(matches!(
            inspect_and_migrate(
                "pkgs/tools/demo.nix",
                full_recipe,
                &default_options(MigrateMode::Preview)
            )?,
            InspectionOutcome::AlreadyMigrated {
                helper: HelperKind::MkUpstream
            }
        ));
        Ok(())
    }

    #[test]
    fn refuses_unsupported_recipes_fail_closed() -> Result<()> {
        let multi_source = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
  extra = fetchurl { urls = ["https://example.org/a.tar.gz"]; hash = "sha256-AAA="; };
in mkDerivation {
  pname = "multi";
  inherit version;
  src = fetchurl { urls = ["https://example.org/b-${version}.tar.gz"]; hash = "sha256-BBB="; };
}
"#;
        assert!(matches!(
            inspect_and_migrate("pkgs/tools/multi.nix", multi_source, &default_options(MigrateMode::Preview))?,
            InspectionOutcome::Unsupported(msg) if msg.contains("2 `fetchurl` calls")
        ));

        let fetchgit_recipe = r#"{ mkDerivation, fetchgit }: let
  version = "1.0.0";
in mkDerivation {
  pname = "gitpkg";
  inherit version;
  src = fetchgit { url = "https://github.com/org/repo"; rev = "v${version}"; hash = "sha256-AAA="; };
}
"#;
        assert!(matches!(
            inspect_and_migrate("pkgs/tools/gitpkg.nix", fetchgit_recipe, &default_options(MigrateMode::Preview))?,
            InspectionOutcome::Unsupported(msg) if msg.contains("fetchgit")
        ));

        let custom_interp = r#"{ mkDerivation, fetchurl }: let
  version = "3.53.4";
  srcVersion = "3530400";
in mkDerivation {
  pname = "sqlite";
  inherit version;
  src = fetchurl { urls = ["https://www.sqlite.org/2026/sqlite-autoconf-${srcVersion}.tar.gz"]; hash = "sha256-AAA="; };
}
"#;
        assert!(matches!(
            inspect_and_migrate("pkgs/db/sqlite.nix", custom_interp, &default_options(MigrateMode::Preview))?,
            InspectionOutcome::Unsupported(msg) if msg.contains("unsupported Nix interpolation")
        ));

        let http_recipe = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
in mkDerivation {
  pname = "insecure";
  inherit version;
  src = fetchurl { urls = ["http://example.org/insecure-${version}.tar.gz"]; hash = "sha256-AAA="; };
}
"#;
        assert!(matches!(
            inspect_and_migrate("pkgs/tools/insecure.nix", http_recipe, &default_options(MigrateMode::Preview))?,
            InspectionOutcome::Unsupported(msg) if msg.contains("non-HTTPS")
        ));
        Ok(())
    }

    #[test]
    fn check_write_and_json_envelope_end_to_end() -> Result<()> {
        let repo = create_temp_repo();
        let recipe_path = repo.path().join("pkgs/tools/sample.nix");
        fs::write(
            &recipe_path,
            r#"##! sample — Test package
{
  lib,
  mkDerivation,
  fetchurl,
}: let
  version = "1.2.3";
in
  mkDerivation {
    pname = "sample";
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/andyl-technologies/sample/releases/download/v${version}/sample-${version}.tar.xz"
      ];
      hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
    };
  }
"#,
        )?;

        // 1. `--check` fails before migration.
        let (check_report, check_disp, _, _) = execute_migration(
            repo.path(),
            &["sample".to_string()],
            &default_options(MigrateMode::Check),
        )?;
        assert_eq!(check_disp, CommandDisposition::ActionRequired);
        assert_eq!(check_report.status, "needs-migration");
        assert_eq!(check_report.files.len(), 1);
        assert_eq!(check_report.files[0].status, FileStatus::NeedsMigration);

        // 2. Preview JSON envelope carries status, files, patch, provider, warnings.
        let (preview_report, preview_disp, _, _) = execute_migration(
            repo.path(),
            &["sample".to_string()],
            &default_options(MigrateMode::Preview),
        )?;
        assert_eq!(preview_disp, CommandDisposition::Success);
        let json = serde_json::to_value(&preview_report)?;
        assert_eq!(json["status"], "preview");
        assert_eq!(json["provider"], "github-releases");
        assert!(json["files"].is_array());
        assert_eq!(json["files"][0]["path"], "pkgs/tools/sample.nix");
        assert!(
            json["patch"]
                .as_str()
                .is_some_and(|patch| patch.contains("mkGithubUpstream"))
        );
        assert!(json["warnings"].is_array());
        // Preview must not modify disk.
        assert!(fs::read_to_string(&recipe_path)?.contains("fetchurl"));

        // 3. `--write` atomically rewrites the file.
        let (write_report, write_disp, _, _) = execute_migration(
            repo.path(),
            &["pkgs/tools/sample.nix".to_string()],
            &default_options(MigrateMode::Write),
        )?;
        assert_eq!(write_disp, CommandDisposition::Success);
        assert_eq!(write_report.status, "migrated");
        assert_eq!(write_report.files[0].status, FileStatus::Migrated);
        let written = fs::read_to_string(&recipe_path)?;
        assert!(written.contains("mkGithubUpstream"));
        assert!(written.contains("update = upstream.update;"));

        // 4. Subsequent `--check` succeeds with `already-migrated`.
        let (recheck_report, recheck_disp, _, _) = execute_migration(
            repo.path(),
            &["sample".to_string()],
            &default_options(MigrateMode::Check),
        )?;
        assert_eq!(recheck_disp, CommandDisposition::Success);
        assert_eq!(recheck_report.status, "already-migrated");
        assert_eq!(recheck_report.files[0].status, FileStatus::AlreadyMigrated);
        Ok(())
    }

    #[test]
    fn preserves_multi_url_mirrors_and_rejects_manual_or_traversal_targets() -> Result<()> {
        let multi_mirror = r#"##! libarchive — Multi-format archive library
{
  lib,
  mkDerivation,
  fetchurl,
  gnumake,
}: let
  version = "3.8.9";
in
  mkDerivation {
    pname = "libarchive";
    version = "=${version}";
    src = fetchurl {
      urls = [
        "https://www.libarchive.org/downloads/libarchive-${version}.tar.xz"
        "https://github.com/libarchive/libarchive/releases/download/v${version}/libarchive-${version}.tar.xz"
      ];
      hash = "sha256-iIyTT52VZI7LkWPcjiOrgKR27LgajxFUcEoie1tnbd4=";
    };
    buildDeps = [gnumake];
  }
"#;
        let outcome = inspect_and_migrate(
            "pkgs/libs/libarchive.nix",
            multi_mirror,
            &default_options(MigrateMode::Preview),
        )?;
        let InspectionOutcome::Migrated(planned) = outcome else {
            panic!("expected multi-mirror migration, got {outcome:?}");
        };
        assert_eq!(planned.helper, HelperKind::MkUpstream);
        assert_eq!(planned.provider, "github-releases");
        assert!(
            planned
                .formatted_source
                .contains("authority = \"www.libarchive.org\";")
        );
        assert!(
            planned
                .formatted_source
                .contains("authority = \"github.com\";")
        );
        assert!(planned.formatted_source.contains("\"codeload.github.com\""));
        assert!(planned.formatted_source.contains("\"www.libarchive.org\""));

        let manual = r#"{ mkDerivation, mkManualUpstream }: let
  upstream = mkManualUpstream { unitId = "linux-6"; };
in mkDerivation { pname = "linux"; version = upstream.version; }
"#;
        assert!(matches!(
            inspect_and_migrate("pkgs/kernel/linux.nix", manual, &default_options(MigrateMode::Preview))?,
            InspectionOutcome::Unsupported(msg) if msg.contains("mkManualUpstream")
        ));

        let repo = create_temp_repo();
        assert!(resolve_target(repo.path(), "../outside.nix").is_err());
        assert!(resolve_target(repo.path(), "nonexistent-pkg").is_err());
        assert!(SeriesSpec::parse("1.2.3").is_err());
        assert!(SeriesSpec::parse("").is_err());
        Ok(())
    }

    #[test]
    fn write_mode_is_atomic_when_batch_contains_unsupported_recipe() -> Result<()> {
        let repo = create_temp_repo();
        let good_path = repo.path().join("pkgs/tools/good.nix");
        let bad_path = repo.path().join("pkgs/tools/bad.nix");
        let good_src = r#"{ mkDerivation, fetchurl }: let
  version = "1.0.0";
in mkDerivation {
  pname = "good";
  inherit version;
  src = fetchurl {
    urls = ["https://github.com/org/good/archive/refs/tags/v${version}.tar.gz"];
    hash = "sha256-16BlR4Ok2lKdG7eTt62cMxgCCvd2Z7yuNfldDkKnkvM=";
  };
}
"#;
        fs::write(&good_path, good_src)?;
        fs::write(
            &bad_path,
            r#"{ mkDerivation, fetchgit }: mkDerivation { pname = "bad"; version = "1.0.0"; src = fetchgit { url = "https://github.com/org/bad"; rev = "v1.0.0"; hash = "sha256-AAA="; }; }"#,
        )?;

        let (report, disp, _, _) = execute_migration(
            repo.path(),
            &["good".to_string(), "bad".to_string()],
            &default_options(MigrateMode::Write),
        )?;
        assert_eq!(disp, CommandDisposition::OperationFailed);
        assert_eq!(report.status, "failed");
        // Good file must remain untouched when another target in the batch failed.
        assert_eq!(fs::read_to_string(&good_path)?, good_src);
        Ok(())
    }
}
