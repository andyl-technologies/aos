//! AST-driven migration from legacy `fetchurl` recipes to `mkUpstream` / `mkGithubUpstream`.
//!
//! `aos maintain migrate` inspects legacy package definitions under `pkgs/` using
//! `rnix`, extracts their literal `version`, `urls`, and SRI `hash`, generates a
//! validated `mkGithubUpstream` or `mkUpstream` contract, updates the top-level
//! parameter list and `mkDerivation` arguments, formats the result with embedded
//! `alejandra`, and verifies a clean `rnix` syntax round-trip before writing.
//!
//! # Machine output envelope (`--json`)
//!
//! ```json
//! {
//!   "schemaVersion": "aos.maintain.migrate/v1",
//!   "command": "migrate",
//!   "mode": "preview",
//!   "status": "preview",
//!   "provider": "github-releases",
//!   "files": [],
//!   "patch": "",
//!   "warnings": []
//! }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, escape_terminal,
};
use ignore::WalkBuilder;
use rnix::StrPart;
use rnix::types::{
    Apply, AttrSet, EntryHolder as _, Ident, KeyValue, Lambda, LetIn, List, Pattern, Root, Str,
    TokenWrapper as _, TypedNode as _, Wrapper as _,
};
use serde::Serialize;
use tempfile::NamedTempFile;

use crate::cli::{Cli, MaintainArgs, MaintainMigrateArgs, MaintainMigrateRisk};

use super::{completion, diagnostic, write_json};

const MIGRATE_CLI_SCHEMA: &str = "aos.maintain.migrate/v1";
const MAX_RECIPE_BYTES: u64 = 4 * 1024 * 1024;
const UNSUPPORTED_FETCHERS: &[&str] = &[
    "fetchBazelDeps",
    "fetchCargoDeps",
    "fetchCargoVendor",
    "fetchGoModules",
    "fetchNpmDeps",
];
const GITHUB_REDIRECT_HOSTS: &[&str] = &[
    "codeload.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];
const ARCHIVE_SUFFIXES: &[&str] = &[".tar.gz", ".tar.xz", ".tar.bz2", ".tgz", ".zip"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MigrateMode {
    Preview,
    Write,
    Check,
}

impl MigrateMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Write => "write",
            Self::Check => "check",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HelperKind {
    MkUpstream,
    MkGithubUpstream,
}

impl HelperKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MkUpstream => "mkUpstream",
            Self::MkGithubUpstream => "mkGithubUpstream",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum FileStatus {
    Preview,
    Migrated,
    AlreadyMigrated,
    NeedsMigration,
    Unsupported,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SeriesSpec {
    major: u64,
    minor: Option<u64>,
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
struct MigrateOptions {
    mode: MigrateMode,
    risk: Option<MaintainMigrateRisk>,
    series: Option<SeriesSpec>,
    repology: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MigrateReport {
    schema_version: &'static str,
    command: &'static str,
    mode: &'static str,
    status: String,
    provider: Option<String>,
    files: Vec<FileMigrationRecord>,
    patch: String,
    warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct FileMigrationRecord {
    target: String,
    path: Option<String>,
    status: FileStatus,
    helper: Option<String>,
    provider: Option<String>,
    unit_id: Option<String>,
    version: Option<String>,
    repository: Option<String>,
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    patch: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum SegmentPart {
    Literal(String),
    ComparisonVersion,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TemplateSegment {
    Literal(String),
    Parts(Vec<SegmentPart>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedUrlTemplate {
    authority: String,
    path: Vec<TemplateSegment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum DiscoverySpec {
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
    const fn provider_name(&self) -> &'static str {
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
struct KnownUpstreamHint {
    discovery: DiscoverySpec,
    repology: &'static str,
    default_risk: MaintainMigrateRisk,
}

#[derive(Clone, Debug)]
struct PlannedMigration {
    helper: HelperKind,
    provider: String,
    unit_id: String,
    version: String,
    repository: Option<String>,
    formatted_source: String,
    patch: String,
    warnings: Vec<String>,
}

#[derive(Clone, Debug)]
enum InspectionOutcome {
    AlreadyMigrated { helper: HelperKind },
    Migrated(PlannedMigration),
    Unsupported(String),
}

struct PendingWrite {
    abs_path: PathBuf,
    formatted_source: String,
    record_index: usize,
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

struct ResolvedTarget {
    relative: String,
    absolute: PathBuf,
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
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("recipe path {} has no parent directory", path.display()))?;

    let mut temp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temporary file in {}", parent.display()))?;
    temp.write_all(formatted_source.as_bytes())
        .with_context(|| format!("writing temporary migrated recipe for {}", path.display()))?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(original_mode))
        .with_context(|| format!("restoring permissions for {}", path.display()))?;
    temp.as_file()
        .sync_all()
        .with_context(|| format!("syncing migrated recipe for {}", path.display()))?;
    temp.persist(path)
        .map_err(|error| error.error)
        .with_context(|| format!("atomically replacing {}", path.display()))?;
    Ok(())
}

/// Inspects one Nix package recipe and generates its migrated `mkUpstream` or
/// `mkGithubUpstream` representation without touching the filesystem.
fn inspect_and_migrate(
    owner_path: &str,
    source: &str,
    options: &MigrateOptions,
) -> Result<InspectionOutcome> {
    let parsed = rnix::parse(source);
    if !parsed.errors().is_empty() {
        bail!("recipe is not valid Nix syntax");
    }

    // Detect already-migrated or manual recipes before attempting rewrites.
    for apply in parsed.node().descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        match lambda.to_string().trim() {
            "mkUpstream" => {
                return Ok(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkUpstream,
                });
            }
            "mkGithubUpstream" => {
                return Ok(InspectionOutcome::AlreadyMigrated {
                    helper: HelperKind::MkGithubUpstream,
                });
            }
            "mkManualUpstream" => {
                return Ok(InspectionOutcome::Unsupported(
                    "recipe already declares mkManualUpstream; migrate manually to opt into automated discovery"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }

    // Refuse recipes with fetchgit or derived fixed-output artifact fetchers so
    // we never silently drop declared fixed-output associations.
    let mut fetchurl_calls = Vec::new();
    for apply in parsed.node().descendants().filter_map(Apply::cast) {
        let Some(lambda) = apply.lambda() else {
            continue;
        };
        let callee = lambda.to_string();
        let callee = callee.trim();
        if callee == "fetchgit" || callee.ends_with(".fetchgit") {
            return Ok(InspectionOutcome::Unsupported(
                "recipe uses fetchgit; mkUpstream currently only supports fetchurl sources"
                    .to_string(),
            ));
        }
        if UNSUPPORTED_FETCHERS
            .iter()
            .any(|name| callee == *name || callee.ends_with(&format!(".{name}")))
        {
            return Ok(InspectionOutcome::Unsupported(format!(
                "recipe uses derived fixed-output materializer `{callee}`; declare artifact slots manually"
            )));
        }
        if callee == "fetchurl" {
            fetchurl_calls.push(apply);
        }
    }

    if fetchurl_calls.is_empty() {
        return Ok(InspectionOutcome::Unsupported(
            "recipe contains no `fetchurl` call to migrate".to_string(),
        ));
    }
    if fetchurl_calls.len() > 1 {
        return Ok(InspectionOutcome::Unsupported(format!(
            "recipe contains {} `fetchurl` calls; multi-source recipes require manual migration",
            fetchurl_calls.len()
        )));
    }

    let root = Root::cast(parsed.node())
        .ok_or_else(|| anyhow::anyhow!("parsed Nix document lacked a root node"))?;
    let Some(root_expr) = root.inner() else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe is empty".to_string(),
        ));
    };
    let Some(lambda) = Lambda::cast(root_expr) else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe root must be a `{ ... }:` function".to_string(),
        ));
    };
    let Some(pattern) = lambda.arg().and_then(Pattern::cast) else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe function must accept an attribute-set pattern `{ ... }:`".to_string(),
        ));
    };
    let Some(body) = lambda.body() else {
        return Ok(InspectionOutcome::Unsupported(
            "recipe function has no body".to_string(),
        ));
    };

    let let_in = LetIn::cast(body.clone());
    let drv_region = match &let_in {
        Some(let_expr) => let_expr
            .body()
            .ok_or_else(|| anyhow::anyhow!("let-expression lacks a body"))?,
        None => body.clone(),
    };

    let mk_derivations = find_mk_derivation_calls(&drv_region);
    if mk_derivations.len() != 1 {
        return Ok(InspectionOutcome::Unsupported(format!(
            "expected exactly one `mkDerivation {{ ... }}` call in recipe body, found {}",
            mk_derivations.len()
        )));
    }
    let drv_set = mk_derivations
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("mkDerivation call disappeared"))?;

    if find_direct_entry(&drv_set, "update").is_some() || has_direct_inherit(&drv_set, "update") {
        return Ok(InspectionOutcome::Unsupported(
            "mkDerivation already declares an `update` attribute".to_string(),
        ));
    }

    // Locate the literal `version` binding (prefer `let`, fall back to `mkDerivation`).
    let let_version_entry = let_in
        .as_ref()
        .and_then(|let_expr| find_let_entry(let_expr, "version"));
    let drv_version_entry = find_direct_entry(&drv_set, "version");

    let (version, version_in_let, version_entry_node) =
        match (&let_version_entry, &drv_version_entry) {
            (Some(entry), _) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Ok(InspectionOutcome::Unsupported(
                        "`version` in `let` block is not a plain string literal".to_string(),
                    ));
                };
                (val, true, entry.clone())
            }
            (None, Some(entry)) => {
                let Some(val) = entry.value().and_then(|node| string_literal(&node)) else {
                    return Ok(InspectionOutcome::Unsupported(
                        "`version` in `mkDerivation` is not a plain string literal".to_string(),
                    ));
                };
                (val, false, entry.clone())
            }
            (None, None) => {
                return Ok(InspectionOutcome::Unsupported(
                    "recipe does not declare a literal `version = \"...\"` binding".to_string(),
                ));
            }
        };

    if version.is_empty() {
        return Ok(InspectionOutcome::Unsupported(
            "recipe declares an empty `version` literal".to_string(),
        ));
    }

    // Locate the single `src = fetchurl { ... };` binding.
    let src_in_drv = find_direct_entry(&drv_set, "src");
    let src_in_let = let_in
        .as_ref()
        .and_then(|let_expr| find_let_entry(let_expr, "src"));
    let fetchurl_apply = fetchurl_calls
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("fetchurl call disappeared"))?;
    let Some(fetchurl_set) = fetchurl_apply.value().and_then(AttrSet::cast) else {
        return Ok(InspectionOutcome::Unsupported(
            "`fetchurl` argument must be a literal attribute set".to_string(),
        ));
    };

    let (src_entry, src_is_in_let) = if let Some(entry) = &src_in_drv
        && entry
            .value()
            .is_some_and(|node| node.text_range() == fetchurl_apply.node().text_range())
    {
        (entry.clone(), false)
    } else if let Some(entry) = &src_in_let
        && entry
            .value()
            .is_some_and(|node| node.text_range() == fetchurl_apply.node().text_range())
    {
        (entry.clone(), true)
    } else {
        return Ok(InspectionOutcome::Unsupported(
            "`fetchurl` call is not directly bound to `src = fetchurl { ... };`".to_string(),
        ));
    };

    // Extract and validate `urls` / `url` and `hash`.
    let extracted_fetch = match extract_fetchurl(&fetchurl_set, &version) {
        Ok(extracted) => extracted,
        Err(reason) => return Ok(InspectionOutcome::Unsupported(reason)),
    };

    let attr_name = Path::new(owner_path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| anyhow::anyhow!("cannot derive package attribute name from {owner_path}"))?
        .to_string();
    let pname = find_direct_entry(&drv_set, "pname")
        .and_then(|entry| entry.value())
        .and_then(|node| string_literal(&node))
        .unwrap_or_else(|| attr_name.clone());
    let homepage = find_meta_homepage(&drv_set);

    let ClassifiedUpstream {
        helper,
        discovery,
        repology_hint,
        default_risk: inferred_risk,
        mut warnings,
    } = classify_upstream(
        &attr_name,
        &pname,
        &version,
        &extracted_fetch.templates,
        homepage.as_deref(),
        options,
    )?;

    let (version_scheme, inferred_major) = classify_version(&version);
    if version_scheme == "provider" {
        warnings.push(format!(
            "version {version:?} is neither semver nor dotted numeric; review releasePolicy.versionScheme"
        ));
    }

    let series = match options.series {
        Some(explicit) => Some(explicit),
        None => inferred_major.map(|major| SeriesSpec { major, minor: None }),
    };
    let stream = series
        .map(SeriesSpec::stream_label)
        .unwrap_or_else(|| "main".to_string());
    let unit_id = format!("{attr_name}-{stream}");
    let risk_floor = options.risk.unwrap_or(inferred_risk);
    let repology = options
        .repology
        .clone()
        .or_else(|| repology_hint.map(str::to_string));

    let upstream_binding = match helper {
        HelperKind::MkGithubUpstream => render_github_upstream(
            &unit_id,
            &attr_name,
            &stream,
            owner_path,
            &version,
            &discovery,
            repology.as_deref(),
            series,
            version_scheme,
            risk_floor,
            options.risk.is_some(),
            &extracted_fetch.templates,
            &extracted_fetch.hash,
        )?,
        HelperKind::MkUpstream => render_full_upstream(
            &unit_id,
            &attr_name,
            &stream,
            owner_path,
            &version,
            &discovery,
            repology.as_deref(),
            series,
            version_scheme,
            risk_floor,
            &extracted_fetch.templates,
            &extracted_fetch.hash,
        )?,
    };

    // Build byte-range edits on the original source so every unrelated comment
    // and section stays intact, then format with embedded `alejandra`.
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    // 1. Inject `mkGithubUpstream` or `mkUpstream` into function parameter list.
    let fetchurl_used_elsewhere =
        is_ident_used_outside(&body, "fetchurl", fetchurl_apply.node().text_range());
    edits.push(build_pattern_edit(
        source,
        &pattern,
        helper.as_str(),
        fetchurl_used_elsewhere,
    )?);

    let update_expr = match helper {
        HelperKind::MkGithubUpstream => "upstream.update".to_string(),
        HelperKind::MkUpstream => {
            format!(
                "upstream.forPackage {{ member = {}; }}",
                nix_string(&attr_name)?
            )
        }
    };

    // 2. Rewrite `version` / `let` block and `src` / `update`.
    let version_binding = match helper {
        HelperKind::MkGithubUpstream => "inherit (upstream) version;",
        HelperKind::MkUpstream => "version = upstream.version;",
    };

    if let Some(_let_expr) = &let_in {
        if version_in_let {
            let range = version_entry_node.node().text_range();
            edits.push((
                usize::from(range.start()),
                usize::from(range.end()),
                format!("{upstream_binding}\n  {version_binding}"),
            ));
        } else {
            // `let` exists, but `version` was declared inside `mkDerivation`.
            let let_insert = find_let_body_insert_offset(source, &body)?;
            edits.push((
                let_insert,
                let_insert,
                format!("\n  {upstream_binding}\n  {version_binding}\n"),
            ));
            let ver_range = version_entry_node.node().text_range();
            edits.push((
                usize::from(ver_range.start()),
                usize::from(ver_range.end()),
                "inherit version;".to_string(),
            ));
        }

        let src_range = src_entry.node().text_range();
        if src_is_in_let {
            edits.push((
                usize::from(src_range.start()),
                usize::from(src_range.end()),
                format!(
                    "src = upstream.components.main.sources.source;\n  update = {update_expr};"
                ),
            ));
            if let Some(inherit_src) = find_direct_inherit_entry(&drv_set, "src") {
                let end = usize::from(inherit_src.node().text_range().end());
                edits.push((end, end, "\n    inherit update;".to_string()));
            } else {
                let insert_at = find_attrset_insert_offset(&drv_set)?;
                edits.push((insert_at, insert_at, "\n    inherit update;".to_string()));
            }
        } else {
            edits.push((
                usize::from(src_range.start()),
                usize::from(src_range.end()),
                format!(
                    "src = upstream.components.main.sources.source;\n    update = {update_expr};"
                ),
            ));
        }
    } else {
        // No `let` block: wrap the body in `let upstream = ...; in ...`.
        let body_start = usize::from(body.text_range().start());
        edits.push((
            body_start,
            body_start,
            format!("let\n  {upstream_binding}\n  {version_binding}\nin\n  "),
        ));

        let ver_range = version_entry_node.node().text_range();
        edits.push((
            usize::from(ver_range.start()),
            usize::from(ver_range.end()),
            "inherit version;".to_string(),
        ));

        let src_range = src_entry.node().text_range();
        edits.push((
            usize::from(src_range.start()),
            usize::from(src_range.end()),
            format!("src = upstream.components.main.sources.source;\n    update = {update_expr};"),
        ));
    }

    let rewritten = apply_edits(source, edits)?;
    let (fmt_status, formatted) = alejandra::format::in_memory(owner_path.to_string(), rewritten);
    if let alejandra::format::Status::Error(error) = fmt_status {
        bail!("alejandra failed to format migrated recipe: {error}");
    }

    let reparsed = rnix::parse(&formatted);
    if !reparsed.errors().is_empty() {
        bail!("migrated recipe failed Nix syntax round-trip verification");
    }

    let patch = unified_diff(owner_path, source, &formatted);

    Ok(InspectionOutcome::Migrated(PlannedMigration {
        helper,
        provider: discovery.provider_name().to_string(),
        unit_id,
        version,
        repository: discovery.repository().map(str::to_string),
        formatted_source: formatted,
        patch,
        warnings,
    }))
}

struct ExtractedFetchurl {
    templates: Vec<ParsedUrlTemplate>,
    hash: String,
}

fn extract_fetchurl(
    set: &AttrSet,
    version: &str,
) -> std::result::Result<ExtractedFetchurl, String> {
    let mut urls_node: Option<rnix::SyntaxNode> = None;
    let mut single_url_node: Option<rnix::SyntaxNode> = None;
    let mut hash_node: Option<rnix::SyntaxNode> = None;

    if let Some(inherit) = set.inherits().next() {
        return Err(format!(
            "`fetchurl` uses `inherit` ({}); unsupported by automated migration",
            inherit.node()
        ));
    }

    for entry in set.entries() {
        let Some(key) = entry.key() else {
            return Err("`fetchurl` contains an attribute without a key".to_string());
        };
        let key_parts = key
            .path()
            .map(|node| Ident::cast(node).map(|ident| ident.as_str().to_string()))
            .collect::<Option<Vec<_>>>();
        let Some([field]) = key_parts.as_deref() else {
            return Err("`fetchurl` uses a dynamic or nested attribute key".to_string());
        };
        let Some(value) = entry.value() else {
            return Err(format!("`fetchurl.{field}` has no value"));
        };
        match field.as_str() {
            "urls" => urls_node = Some(value),
            "url" => single_url_node = Some(value),
            "hash" => hash_node = Some(value),
            other => {
                return Err(format!(
                    "`fetchurl` sets unsupported attribute `{other}`; migrate manually"
                ));
            }
        }
    }

    let Some(hash) = hash_node.as_ref().and_then(string_literal) else {
        return Err("`fetchurl` lacks a literal SRI `hash = \"sha256-...\"`".to_string());
    };
    if !hash.starts_with("sha256-") {
        return Err(format!(
            "`fetchurl.hash` must be a `sha256-...` SRI hash (found {hash:?})"
        ));
    }

    let url_nodes = match (urls_node, single_url_node) {
        (Some(list_node), None) => {
            let Some(list) = List::cast(list_node) else {
                return Err("`fetchurl.urls` must be a literal list of URL strings".to_string());
            };
            list.items().collect::<Vec<_>>()
        }
        (None, Some(url_node)) => vec![url_node],
        (Some(_), Some(_)) => {
            return Err("`fetchurl` specifies both `url` and `urls`".to_string());
        }
        (None, None) => {
            return Err("`fetchurl` specifies neither `urls` nor `url`".to_string());
        }
    };

    if url_nodes.is_empty() {
        return Err("`fetchurl.urls` is empty".to_string());
    }

    let mut templates = Vec::with_capacity(url_nodes.len());
    for node in url_nodes {
        let Some(url_str) = Str::cast(node) else {
            return Err("every `fetchurl` URL entry must be a Nix string".to_string());
        };
        templates.push(parse_nix_url_template(&url_str, version)?);
    }

    Ok(ExtractedFetchurl { templates, hash })
}

/// Converts one Nix string expression (possibly containing `${version}`) into a
/// structured [`ParsedUrlTemplate`].
fn parse_nix_url_template(
    url_str: &Str,
    version: &str,
) -> std::result::Result<ParsedUrlTemplate, String> {
    #[derive(Clone)]
    enum RawToken {
        Lit(String),
        Version,
    }

    let mut tokens = Vec::new();
    for part in url_str.parts() {
        match part {
            StrPart::Literal(lit) => {
                if !lit.is_empty() {
                    tokens.push(RawToken::Lit(lit));
                }
            }
            StrPart::Ast(expr) => {
                let inner = if expr.kind() == rnix::SyntaxKind::NODE_STRING_INTERPOL {
                    expr.first_child().unwrap_or(expr)
                } else {
                    expr
                };
                let is_version_ident =
                    Ident::cast(inner.clone()).is_some_and(|ident| ident.as_str() == "version");
                if !is_version_ident {
                    return Err(format!(
                        "URL contains unsupported Nix interpolation `${{{}}}`; only `${{version}}` is supported",
                        inner.to_string().trim()
                    ));
                }
                tokens.push(RawToken::Version);
            }
        }
    }

    let Some(RawToken::Lit(first)) = tokens.first_mut() else {
        return Err("URL must begin with a fixed `https://` origin".to_string());
    };
    let Some(after_scheme) = first.strip_prefix("https://") else {
        return Err(
            "non-HTTPS source URL cannot be represented by mkUpstream (requires `https://`)"
                .to_string(),
        );
    };
    let Some((authority, rest_first)) = after_scheme.split_once('/') else {
        return Err("source URL lacks a path after hostname".to_string());
    };
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        || authority.contains("..")
    {
        return Err(format!(
            "source URL authority {authority:?} is not a fixed ASCII hostname"
        ));
    }
    let authority = authority.to_string();
    *first = rest_first.to_string();

    // Split path tokens on `/`, rejecting query strings, fragments, or empty segments.
    let mut raw_segments: Vec<Vec<SegmentPart>> = vec![Vec::new()];
    for token in tokens {
        match token {
            RawToken::Version => {
                if let Some(current) = raw_segments.last_mut() {
                    current.push(SegmentPart::ComparisonVersion);
                }
            }
            RawToken::Lit(text) => {
                if text.contains('?') || text.contains('#') {
                    return Err(
                        "source URL contains query parameters or fragments unsupported by mkUpstream"
                            .to_string(),
                    );
                }
                for (index, piece) in text.split('/').enumerate() {
                    if index > 0 {
                        raw_segments.push(Vec::new());
                    }
                    if !piece.is_empty()
                        && let Some(current) = raw_segments.last_mut()
                    {
                        push_literal_with_version_substitution(current, piece, version)?;
                    }
                }
            }
        }
    }

    let mut path = Vec::with_capacity(raw_segments.len());
    for parts in raw_segments {
        if parts.is_empty() {
            return Err("source URL contains an empty path segment".to_string());
        }
        match parts.as_slice() {
            [SegmentPart::Literal(single)] => {
                validate_safe_segment_text(single)?;
                path.push(TemplateSegment::Literal(single.clone()));
            }
            _ => {
                for part in &parts {
                    if let SegmentPart::Literal(lit) = part {
                        validate_safe_segment_text(lit)?;
                    }
                }
                path.push(TemplateSegment::Parts(parts));
            }
        }
    }

    if path.is_empty() {
        return Err("source URL path is empty".to_string());
    }

    Ok(ParsedUrlTemplate { authority, path })
}

fn push_literal_with_version_substitution(
    parts: &mut Vec<SegmentPart>,
    literal: &str,
    version: &str,
) -> std::result::Result<(), String> {
    if version.len() >= 3 && literal.contains(version) {
        let mut remainder = literal;
        while let Some(pos) = remainder.find(version) {
            let prefix = &remainder[..pos];
            if !prefix.is_empty() {
                parts.push(SegmentPart::Literal(prefix.to_string()));
            }
            parts.push(SegmentPart::ComparisonVersion);
            remainder = &remainder[pos + version.len()..];
        }
        if !remainder.is_empty() {
            parts.push(SegmentPart::Literal(remainder.to_string()));
        }
    } else {
        parts.push(SegmentPart::Literal(literal.to_string()));
    }
    Ok(())
}

fn validate_safe_segment_text(text: &str) -> std::result::Result<(), String> {
    if text.is_empty()
        || !text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+')
        })
    {
        return Err(format!(
            "URL path text {text:?} contains characters outside mkUpstream's safe segment alphabet"
        ));
    }
    Ok(())
}

struct ClassifiedUpstream {
    helper: HelperKind,
    discovery: DiscoverySpec,
    repology_hint: Option<&'static str>,
    default_risk: MaintainMigrateRisk,
    warnings: Vec<String>,
}

fn classify_upstream(
    attr_name: &str,
    pname: &str,
    _version: &str,
    templates: &[ParsedUrlTemplate],
    homepage: Option<&str>,
    options: &MigrateOptions,
) -> Result<ClassifiedUpstream> {
    let mut warnings = Vec::new();
    let known = known_upstream_hint(attr_name).or_else(|| known_upstream_hint(pname));
    let default_risk = known
        .as_ref()
        .map_or(MaintainMigrateRisk::Normal, |hint| hint.default_risk);
    let repology_hint = known.as_ref().map(|hint| hint.repology);

    // 1. Primary URL is a GitHub release or tag archive -> `mkGithubUpstream`.
    if let Some(first) = templates.first()
        && let Some(gh) = detect_github_url(first)
    {
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkGithubUpstream,
            discovery: gh,
            repology_hint,
            default_risk,
            warnings,
        });
    }

    // 2. Non-GitHub primary URL, but a fallback mirror URL is GitHub -> `mkUpstream`
    //    with the discovered GitHub repository and exact URL list preserved!
    for template in templates.iter().skip(1) {
        if let Some(gh) = detect_github_url(template) {
            return Ok(ClassifiedUpstream {
                helper: HelperKind::MkUpstream,
                discovery: gh,
                repology_hint,
                default_risk,
                warnings,
            });
        }
    }

    // 3. Non-GitHub tarball matching a known core project -> `mkUpstream`.
    if let Some(hint) = known {
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkUpstream,
            discovery: hint.discovery,
            repology_hint: Some(hint.repology),
            default_risk: hint.default_risk,
            warnings,
        });
    }

    // 4. Non-GitHub tarball whose `meta.homepage` points to GitHub -> `mkUpstream`
    //    with a warning to confirm tagPrefix and provider.
    if let Some(repo) = homepage.and_then(extract_github_repo_from_homepage) {
        warnings.push(format!(
            "inferred GitHub discovery repository {repo:?} from meta.homepage; verify provider and tagPrefix"
        ));
        return Ok(ClassifiedUpstream {
            helper: HelperKind::MkUpstream,
            discovery: DiscoverySpec::GithubTags {
                repository: repo,
                tag_prefix: "v".to_string(),
            },
            repology_hint: None,
            default_risk,
            warnings,
        });
    }

    // 5. Generic non-GitHub tarball with no known GitHub repository -> emit a
    //    structured `mkUpstream` contract with an explicit placeholder and warning.
    let repology_note = if options.repology.is_some() {
        ""
    } else {
        " and verify advisors.repology.project"
    };
    warnings.push(format!(
        "non-GitHub source has no known direct discovery repository; replace placeholder discovery.primary.repository{repology_note} before running `aos maintain scan`"
    ));
    Ok(ClassifiedUpstream {
        helper: HelperKind::MkUpstream,
        discovery: DiscoverySpec::GithubTags {
            repository: format!("UPSTREAM-OWNER/{attr_name}"),
            tag_prefix: "v".to_string(),
        },
        repology_hint: None,
        default_risk,
        warnings,
    })
}

fn detect_github_url(template: &ParsedUrlTemplate) -> Option<DiscoverySpec> {
    if template.authority != "github.com" || template.path.len() < 4 {
        return None;
    }
    let TemplateSegment::Literal(owner) = template.path.first()? else {
        return None;
    };
    let TemplateSegment::Literal(repo) = template.path.get(1)? else {
        return None;
    };
    let repository = format!("{owner}/{repo}");

    match (template.path.get(2)?, template.path.get(3)?) {
        // github.com/<owner>/<repo>/releases/download/<tag>/<asset>
        (TemplateSegment::Literal(releases), TemplateSegment::Literal(download))
            if releases == "releases" && download == "download" =>
        {
            let tag_segment = template.path.get(4)?;
            let tag_prefix = extract_tag_prefix(tag_segment, false)?;
            Some(DiscoverySpec::GithubReleases {
                repository,
                tag_prefix,
            })
        }
        // github.com/<owner>/<repo>/archive/refs/tags/<tag>.tar.gz
        (TemplateSegment::Literal(archive), TemplateSegment::Literal(refs))
            if archive == "archive" && refs == "refs" =>
        {
            let TemplateSegment::Literal(tags) = template.path.get(4)? else {
                return None;
            };
            if tags != "tags" {
                return None;
            }
            let tag_segment = template.path.get(5)?;
            let tag_prefix = extract_tag_prefix(tag_segment, true)?;
            Some(DiscoverySpec::GithubTags {
                repository,
                tag_prefix,
            })
        }
        // github.com/<owner>/<repo>/archive/<tag>.tar.gz
        (TemplateSegment::Literal(archive), tag_segment) if archive == "archive" => {
            let tag_prefix = extract_tag_prefix(tag_segment, true)?;
            Some(DiscoverySpec::GithubTags {
                repository,
                tag_prefix,
            })
        }
        _ => None,
    }
}

fn extract_tag_prefix(segment: &TemplateSegment, strip_archive_suffix: bool) -> Option<String> {
    let TemplateSegment::Parts(parts) = segment else {
        return None;
    };
    match parts.as_slice() {
        [SegmentPart::ComparisonVersion] if !strip_archive_suffix => Some(String::new()),
        [SegmentPart::Literal(prefix), SegmentPart::ComparisonVersion] if !strip_archive_suffix => {
            Some(prefix.clone())
        }
        [SegmentPart::ComparisonVersion, SegmentPart::Literal(suffix)]
            if strip_archive_suffix && ARCHIVE_SUFFIXES.contains(&suffix.as_str()) =>
        {
            Some(String::new())
        }
        [
            SegmentPart::Literal(prefix),
            SegmentPart::ComparisonVersion,
            SegmentPart::Literal(suffix),
        ] if strip_archive_suffix && ARCHIVE_SUFFIXES.contains(&suffix.as_str()) => {
            Some(prefix.clone())
        }
        _ => None,
    }
}

fn extract_github_repo_from_homepage(homepage: &str) -> Option<String> {
    let stripped = homepage
        .strip_prefix("https://github.com/")
        .or_else(|| homepage.strip_prefix("http://github.com/"))?;
    let mut parts = stripped.split('/').filter(|part| !part.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?.trim_end_matches(".git");
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn known_upstream_hint(name: &str) -> Option<KnownUpstreamHint> {
    let hint = match name {
        "openssl" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "openssl/openssl".to_string(),
                tag_prefix: "openssl-".to_string(),
            },
            repology: "openssl",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "systemd" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "systemd/systemd".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "systemd",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "linux-pam" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "linux-pam/linux-pam".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "linux-pam",
            default_risk: MaintainMigrateRisk::Critical,
        },
        "audit" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "linux-audit/audit-userspace".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "audit",
            default_risk: MaintainMigrateRisk::High,
        },
        "libselinux" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "SELinuxProject/selinux".to_string(),
                tag_prefix: String::new(),
            },
            repology: "libselinux",
            default_risk: MaintainMigrateRisk::High,
        },
        "libsepol" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "SELinuxProject/selinux".to_string(),
                tag_prefix: String::new(),
            },
            repology: "libsepol",
            default_risk: MaintainMigrateRisk::High,
        },
        "libcap-ng" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "stevegrubb/libcap-ng".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "libcap-ng",
            default_risk: MaintainMigrateRisk::High,
        },
        "tpm2-tss" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "tpm2-software/tpm2-tss".to_string(),
                tag_prefix: String::new(),
            },
            repology: "tpm2-tss",
            default_risk: MaintainMigrateRisk::High,
        },
        "libarchive" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "libarchive/libarchive".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "libarchive",
            default_risk: MaintainMigrateRisk::High,
        },
        "libssh2" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "libssh2/libssh2".to_string(),
                tag_prefix: "libssh2-".to_string(),
            },
            repology: "libssh2",
            default_risk: MaintainMigrateRisk::High,
        },
        "nginx" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubTags {
                repository: "nginx/nginx".to_string(),
                tag_prefix: "release-".to_string(),
            },
            repology: "nginx",
            default_risk: MaintainMigrateRisk::High,
        },
        "rsync" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "RsyncProject/rsync".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "rsync",
            default_risk: MaintainMigrateRisk::High,
        },
        "zlib" => KnownUpstreamHint {
            discovery: DiscoverySpec::GithubReleases {
                repository: "madler/zlib".to_string(),
                tag_prefix: "v".to_string(),
            },
            repology: "zlib",
            default_risk: MaintainMigrateRisk::Normal,
        },
        "go" => KnownUpstreamHint {
            discovery: DiscoverySpec::GoReleases,
            repology: "go",
            default_risk: MaintainMigrateRisk::High,
        },
        _ => return None,
    };
    Some(hint)
}

fn classify_version(version: &str) -> (&'static str, Option<u64>) {
    let parts = version.split('.').collect::<Vec<_>>();
    let all_numeric = !parts.is_empty()
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));

    if all_numeric {
        let major = parts.first().and_then(|part| part.parse::<u64>().ok());
        if parts.len() == 3 && semver::Version::parse(version).is_ok() {
            return ("semver", major);
        }
        return ("numeric", major);
    }

    if let Ok(parsed) = semver::Version::parse(version) {
        return ("semver", Some(parsed.major));
    }

    let leading_digits: String = version.chars().take_while(char::is_ascii_digit).collect();
    let major = (!leading_digits.is_empty())
        .then(|| leading_digits.parse::<u64>().ok())
        .flatten();
    ("provider", major)
}

#[allow(clippy::too_many_arguments)]
fn render_github_upstream(
    unit_id: &str,
    family: &str,
    stream: &str,
    owner: &str,
    version: &str,
    discovery: &DiscoverySpec,
    repology: Option<&str>,
    series: Option<SeriesSpec>,
    version_scheme: &str,
    risk_floor: MaintainMigrateRisk,
    explicit_risk: bool,
    templates: &[ParsedUrlTemplate],
    hash: &str,
) -> Result<String> {
    let (repository, provider, tag_prefix) = match discovery {
        DiscoverySpec::GithubReleases {
            repository,
            tag_prefix,
        } => (repository.as_str(), "github-releases", tag_prefix.as_str()),
        DiscoverySpec::GithubTags {
            repository,
            tag_prefix,
        } => (repository.as_str(), "github-tags", tag_prefix.as_str()),
        DiscoverySpec::GoReleases => {
            bail!("go-releases provider requires mkUpstream, not mkGithubUpstream")
        }
    };
    let upstream_id = discovery.upstream_id(version);

    let mut lines = Vec::new();
    lines.push("upstream = mkGithubUpstream {".to_string());
    lines.push(format!("  unitId = {};", nix_string(unit_id)?));
    lines.push(format!("  family = {};", nix_string(family)?));
    lines.push(format!("  stream = {};", nix_string(stream)?));
    lines.push(format!("  owner = {};", nix_string(owner)?));
    lines.push(format!("  version = {};", nix_string(version)?));
    lines.push(format!("  upstreamId = {};", nix_string(&upstream_id)?));
    lines.push(format!("  repository = {};", nix_string(repository)?));
    lines.push(format!("  provider = {};", nix_string(provider)?));
    if !tag_prefix.is_empty() {
        lines.push(format!("  tagPrefix = {};", nix_string(tag_prefix)?));
    }
    if let Some(project) = repology {
        lines.push(format!("  repology = {};", nix_string(project)?));
    }
    if let Some(series) = series {
        lines.push(format!("  major = {};", series.major));
        if let Some(minor) = series.minor {
            lines.push(format!("  minor = {minor};"));
        }
    }
    if version_scheme != "semver" {
        lines.push(format!(
            "  versionScheme = {};",
            nix_string(version_scheme)?
        ));
    }
    if explicit_risk || risk_floor != MaintainMigrateRisk::Normal {
        lines.push(format!(
            "  riskFloor = {};",
            nix_string(risk_name(risk_floor))?
        ));
    }

    if templates.len() == 1
        && let Some(first) = templates.first()
    {
        lines.push("  source = {".to_string());
        lines.push(format!(
            "    authority = {};",
            nix_string(&first.authority)?
        ));
        lines.push(format!("    path = {};", render_path_list(&first.path)?));
        lines.push(format!("    hash = {};", nix_string(hash)?));
        lines.push("  };".to_string());
    } else {
        let redirect_hosts = compute_redirect_hosts(templates);
        lines.push("  source = {".to_string());
        lines.push(format!(
            "    urlTemplates = {};",
            render_url_templates(templates)?
        ));
        lines.push(format!("    hash = {};", nix_string(hash)?));
        lines.push(format!(
            "    allowedRedirectHosts = {};",
            render_string_list(&redirect_hosts)?
        ));
        lines.push("  };".to_string());
    }
    lines.push("};".to_string());

    Ok(lines.join("\n"))
}

#[allow(clippy::too_many_arguments)]
fn render_full_upstream(
    unit_id: &str,
    family: &str,
    stream: &str,
    owner: &str,
    version: &str,
    discovery: &DiscoverySpec,
    repology: Option<&str>,
    series: Option<SeriesSpec>,
    version_scheme: &str,
    risk_floor: MaintainMigrateRisk,
    templates: &[ParsedUrlTemplate],
    hash: &str,
) -> Result<String> {
    let upstream_id = discovery.upstream_id(version);
    let redirect_hosts = compute_redirect_hosts(templates);
    let repology_project = repology.unwrap_or(family);

    let mut lines = Vec::new();
    lines.push("upstream = mkUpstream {".to_string());
    lines.push("  schema = \"aos.package-update/v1\";".to_string());
    lines.push(format!("  unitId = {};", nix_string(unit_id)?));
    lines.push(format!("  family = {};", nix_string(family)?));
    lines.push(format!("  stream = {};", nix_string(stream)?));
    lines.push(format!("  owner = {};", nix_string(owner)?));
    lines.push("  classification = \"automatic\";".to_string());
    lines.push("  package = {".to_string());
    lines.push(format!("    currentVersion = {};", nix_string(version)?));
    lines.push("    versionProjection = {".to_string());
    lines.push("      kind = \"component-field\";".to_string());
    lines.push("      component = \"main\";".to_string());
    lines.push("      field = \"comparisonVersion\";".to_string());
    lines.push("    };".to_string());
    lines.push("  };".to_string());
    lines.push("  components.main = {".to_string());
    lines.push("    current = {".to_string());
    lines.push(format!("      upstreamId = {};", nix_string(&upstream_id)?));
    lines.push(format!(
        "      comparisonVersion = {};",
        nix_string(version)?
    ));
    lines.push("    };".to_string());
    lines.push("    discovery = {".to_string());
    lines.push("      primary = {".to_string());
    match discovery {
        DiscoverySpec::GoReleases => {
            lines.push("        provider = \"go-releases\";".to_string());
        }
        DiscoverySpec::GithubReleases {
            repository,
            tag_prefix,
        } => {
            lines.push("        provider = \"github-releases\";".to_string());
            lines.push(format!("        repository = {};", nix_string(repository)?));
            if !tag_prefix.is_empty() {
                lines.push(format!("        tagPrefix = {};", nix_string(tag_prefix)?));
            }
        }
        DiscoverySpec::GithubTags {
            repository,
            tag_prefix,
        } => {
            lines.push("        provider = \"github-tags\";".to_string());
            lines.push(format!("        repository = {};", nix_string(repository)?));
            if !tag_prefix.is_empty() {
                lines.push(format!("        tagPrefix = {};", nix_string(tag_prefix)?));
            }
        }
    }
    lines.push("      };".to_string());
    lines.push(format!(
        "      advisors.repology.project = {};",
        nix_string(repology_project)?
    ));
    lines.push("    };".to_string());
    lines.push("    releasePolicy = {".to_string());
    lines.push("      strategy = \"latest-in-series\";".to_string());
    lines.push(format!(
        "      versionScheme = {};",
        nix_string(version_scheme)?
    ));
    if let Some(series) = series {
        match series.minor {
            Some(minor) => {
                lines.push("      series = {".to_string());
                lines.push(format!("        major = {};", series.major));
                lines.push(format!("        minor = {minor};"));
                lines.push("      };".to_string());
            }
            None => {
                lines.push(format!("      series.major = {};", series.major));
            }
        }
    }
    lines.push("      allowPrerelease = false;".to_string());
    lines.push("      minimumAgeDays = 3;".to_string());
    lines.push("    };".to_string());
    lines.push("    sources.source = {".to_string());
    lines.push("      fetcher = \"fetchurl\";".to_string());
    lines.push(format!(
        "      urlTemplates = {};",
        render_url_templates(templates)?
    ));
    lines.push(format!("      hash = {};", nix_string(hash)?));
    lines.push("      hashMode = \"flat\";".to_string());
    lines.push(format!(
        "      allowedRedirectHosts = {};",
        render_string_list(&redirect_hosts)?
    ));
    lines.push("    };".to_string());
    lines.push("  };".to_string());
    lines.push("  policy = {".to_string());
    lines.push("    lifecycle = \"supported\";".to_string());
    lines.push(format!(
        "    riskFloor = {};",
        nix_string(risk_name(risk_floor))?
    ));
    lines.push("  };".to_string());
    lines.push("};".to_string());

    Ok(lines.join("\n"))
}

fn render_url_templates(templates: &[ParsedUrlTemplate]) -> Result<String> {
    let mut rendered = Vec::with_capacity(templates.len());
    for template in templates {
        rendered.push(format!(
            "{{\n  scheme = \"https\";\n  authority = {};\n  path = {};\n}}",
            nix_string(&template.authority)?,
            render_path_list(&template.path)?
        ));
    }
    Ok(format!("[\n{}\n]", rendered.join("\n")))
}

fn render_path_list(segments: &[TemplateSegment]) -> Result<String> {
    let mut rendered = Vec::with_capacity(segments.len());
    for segment in segments {
        match segment {
            TemplateSegment::Literal(lit) => rendered.push(nix_string(lit)?),
            TemplateSegment::Parts(parts) => {
                let mut rendered_parts = Vec::with_capacity(parts.len());
                for part in parts {
                    match part {
                        SegmentPart::Literal(lit) => {
                            rendered_parts.push(format!("{{ literal = {}; }}", nix_string(lit)?));
                        }
                        SegmentPart::ComparisonVersion => {
                            rendered_parts.push(
                                "{ componentField = { component = \"main\"; field = \"comparisonVersion\"; }; }"
                                    .to_string(),
                            );
                        }
                    }
                }
                rendered.push(format!("{{ parts = [ {} ]; }}", rendered_parts.join(" ")));
            }
        }
    }
    Ok(format!("[\n{}\n]", rendered.join("\n")))
}

fn render_string_list(values: &[String]) -> Result<String> {
    let rendered = values
        .iter()
        .map(|value| nix_string(value))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("[ {} ]", rendered.join(" ")))
}

fn compute_redirect_hosts(templates: &[ParsedUrlTemplate]) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for template in templates {
        hosts.insert(template.authority.clone());
        if template.authority == "github.com" {
            for gh_host in GITHUB_REDIRECT_HOSTS {
                hosts.insert((*gh_host).to_string());
            }
        }
    }
    hosts.into_iter().collect()
}

fn build_pattern_edit(
    source: &str,
    pattern: &Pattern,
    helper: &str,
    keep_fetchurl: bool,
) -> Result<(usize, usize, String)> {
    // Check if the helper is already bound in the pattern.
    for entry in pattern.entries() {
        if entry.name().is_some_and(|ident| ident.as_str() == helper) {
            let start = usize::from(entry.node().text_range().start());
            return Ok((start, start, String::new()));
        }
    }

    // Replace `fetchurl` in-place when nothing else in the recipe uses it.
    if !keep_fetchurl {
        for entry in pattern.entries() {
            if let Some(ident) = entry.name()
                && ident.as_str() == "fetchurl"
            {
                let range = ident.node().text_range();
                return Ok((
                    usize::from(range.start()),
                    usize::from(range.end()),
                    helper.to_string(),
                ));
            }
        }
    }

    // Otherwise insert after `mkDerivation` (or after the opening `{`).
    for entry in pattern.entries() {
        if let Some(ident) = entry.name()
            && ident.as_str() == "mkDerivation"
        {
            let end = usize::from(entry.node().text_range().end());
            return Ok((end, end, format!(", {helper}")));
        }
    }

    let pat_start = usize::from(pattern.node().text_range().start());
    let pat_end = usize::from(pattern.node().text_range().end());
    let slice = source
        .get(pat_start..pat_end)
        .ok_or_else(|| anyhow::anyhow!("pattern range out of bounds"))?;
    let brace_offset = slice
        .find('{')
        .ok_or_else(|| anyhow::anyhow!("function pattern lacks opening brace"))?;
    let insert_at = pat_start + brace_offset + 1;
    let needs_comma = pattern.entries().next().is_some();
    let replacement = if needs_comma {
        format!(" {helper},")
    } else {
        format!(" {helper} ")
    };
    Ok((insert_at, insert_at, replacement))
}

fn find_let_body_insert_offset(source: &str, let_node: &rnix::SyntaxNode) -> Result<usize> {
    let start = usize::from(let_node.text_range().start());
    let end = usize::from(let_node.text_range().end());
    let slice = source
        .get(start..end)
        .ok_or_else(|| anyhow::anyhow!("let range out of bounds"))?;
    let let_offset = slice
        .find("let")
        .ok_or_else(|| anyhow::anyhow!("let expression lacks `let` keyword"))?;
    Ok(start + let_offset + "let".len())
}

fn find_attrset_insert_offset(set: &AttrSet) -> Result<usize> {
    if let Some(last) = set.entries().last() {
        return Ok(usize::from(last.node().text_range().end()));
    }
    if let Some(last) = set.inherits().last() {
        return Ok(usize::from(last.node().text_range().end()));
    }
    bail!("mkDerivation attribute set has no entries")
}

fn find_mk_derivation_calls(node: &rnix::SyntaxNode) -> Vec<AttrSet> {
    node.descendants()
        .filter_map(Apply::cast)
        .filter(|apply| {
            apply
                .lambda()
                .is_some_and(|lambda| lambda.to_string().trim() == "mkDerivation")
        })
        .filter_map(|apply| apply.value().and_then(AttrSet::cast))
        .collect()
}

fn find_let_entry(let_in: &LetIn, name: &str) -> Option<KeyValue> {
    let_in
        .entries()
        .find(|entry| single_ident_key(entry).as_deref() == Some(name))
}

fn find_direct_entry(set: &AttrSet, name: &str) -> Option<KeyValue> {
    set.entries()
        .find(|entry| single_ident_key(entry).as_deref() == Some(name))
}

fn find_direct_inherit_entry(set: &AttrSet, name: &str) -> Option<rnix::types::Inherit> {
    set.inherits().find(|inherit| {
        inherit.from().is_none() && inherit.idents().any(|ident| ident.as_str() == name)
    })
}

fn has_direct_inherit(set: &AttrSet, name: &str) -> bool {
    find_direct_inherit_entry(set, name).is_some()
}

fn find_meta_homepage(drv_set: &AttrSet) -> Option<String> {
    let meta = find_direct_entry(drv_set, "meta")?.value()?;
    let meta_set = AttrSet::cast(meta)?;
    let homepage = find_direct_entry(&meta_set, "homepage")?.value()?;
    string_literal(&homepage)
}

fn single_ident_key(entry: &KeyValue) -> Option<String> {
    let key = entry.key()?;
    let mut parts = key.path();
    let first = Ident::cast(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(first.as_str().to_string())
}

fn string_literal(node: &rnix::SyntaxNode) -> Option<String> {
    let string = Str::cast(node.clone())?;
    match string.parts().as_slice() {
        [StrPart::Literal(value)] => Some(value.clone()),
        _ => None,
    }
}

fn is_ident_used_outside(root: &rnix::SyntaxNode, name: &str, excluded: rnix::TextRange) -> bool {
    root.descendants().filter_map(Ident::cast).any(|ident| {
        if ident.as_str() != name {
            return false;
        }
        let range = ident.node().text_range();
        range.start() < excluded.start() || range.end() > excluded.end()
    })
}

fn apply_edits(source: &str, mut edits: Vec<(usize, usize, String)>) -> Result<String> {
    edits.sort_by_key(|edit| (edit.0, edit.1));
    if edits.windows(2).any(|pair| pair[0].1 > pair[1].0) {
        bail!("internal error: generated source edits overlap");
    }
    let mut output = source.to_string();
    for (start, end, replacement) in edits.into_iter().rev() {
        output.replace_range(start..end, &replacement);
    }
    Ok(output)
}

fn nix_string(value: &str) -> Result<String> {
    if value.len() > 4096 || value.bytes().any(|byte| byte == 0) {
        bail!("generated Nix literal is oversized or contains NUL");
    }
    let json = serde_json::to_string(value)?;
    Ok(json.replace("${", "\\${"))
}

const fn risk_name(risk: MaintainMigrateRisk) -> &'static str {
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
fn unified_diff(path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }

    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();

    // Trim shared prefix and suffix to keep LCS memory small even on long recipes.
    let prefix_len = old_lines
        .iter()
        .zip(new_lines.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let old_rem = old_lines.len().saturating_sub(prefix_len);
    let new_rem = new_lines.len().saturating_sub(prefix_len);
    let suffix_len = old_lines[prefix_len..]
        .iter()
        .rev()
        .zip(new_lines[prefix_len..].iter().rev())
        .take(old_rem.min(new_rem))
        .take_while(|(left, right)| left == right)
        .count();

    let old_mid = &old_lines[prefix_len..old_lines.len() - suffix_len];
    let new_mid = &new_lines[prefix_len..new_lines.len() - suffix_len];

    #[derive(Clone, Copy)]
    enum DiffOp<'a> {
        Equal(&'a str),
        Delete(&'a str),
        Insert(&'a str),
    }

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    for line in &old_lines[..prefix_len] {
        ops.push(DiffOp::Equal(line));
    }

    // Standard DP LCS on the changed middle window.
    let rows = old_mid.len();
    let cols = new_mid.len();
    let mut table = vec![0_usize; (rows + 1) * (cols + 1)];
    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            table[i * (cols + 1) + j] = if old_mid[i] == new_mid[j] {
                table[(i + 1) * (cols + 1) + (j + 1)] + 1
            } else {
                table[(i + 1) * (cols + 1) + j].max(table[i * (cols + 1) + (j + 1)])
            };
        }
    }

    let (mut i, mut j) = (0_usize, 0_usize);
    while i < rows && j < cols {
        if old_mid[i] == new_mid[j] {
            ops.push(DiffOp::Equal(old_mid[i]));
            i += 1;
            j += 1;
        } else if table[(i + 1) * (cols + 1) + j] >= table[i * (cols + 1) + (j + 1)] {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }
    while i < rows {
        ops.push(DiffOp::Delete(old_mid[i]));
        i += 1;
    }
    while j < cols {
        ops.push(DiffOp::Insert(new_mid[j]));
        j += 1;
    }

    for line in &old_lines[old_lines.len() - suffix_len..] {
        ops.push(DiffOp::Equal(line));
    }

    // Group non-equal operations into hunks with 3 lines of context.
    const CONTEXT: usize = 3;
    let changed_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(index, op)| (!matches!(op, DiffOp::Equal(_))).then_some(index))
        .collect();
    if changed_indices.is_empty() {
        return String::new();
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for index in changed_indices {
        let start = index.saturating_sub(CONTEXT);
        let end = (index + CONTEXT + 1).min(ops.len());
        if let Some(last) = hunks.last_mut()
            && start <= last.1
        {
            last.1 = end;
            continue;
        }
        hunks.push((start, end));
    }

    let mut output = String::new();
    output.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
    for (hunk_start, hunk_end) in hunks {
        let old_start = ops[..hunk_start]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Insert(_)))
            .count()
            + 1;
        let new_start = ops[..hunk_start]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Delete(_)))
            .count()
            + 1;
        let old_count = ops[hunk_start..hunk_end]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Insert(_)))
            .count();
        let new_count = ops[hunk_start..hunk_end]
            .iter()
            .filter(|op| !matches!(op, DiffOp::Delete(_)))
            .count();

        output.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[hunk_start..hunk_end] {
            match op {
                DiffOp::Equal(line) => {
                    output.push(' ');
                    output.push_str(line);
                    output.push('\n');
                }
                DiffOp::Delete(line) => {
                    output.push('-');
                    output.push_str(line);
                    output.push('\n');
                }
                DiffOp::Insert(line) => {
                    output.push('+');
                    output.push_str(line);
                    output.push('\n');
                }
            }
        }
    }

    output
}

fn render_human(report: &MigrateReport, screen_reader: bool, printer: &Printer) {
    let title = if screen_reader {
        "AOS package maintenance migrate"
    } else {
        "AOS Package Maintenance Migrate"
    };
    printer.header(title);
    printer.kv("Mode", report.mode);
    printer.kv("Status", &report.status);
    if let Some(provider) = &report.provider {
        printer.kv("Provider", provider);
    }
    printer.kv("Targets", &report.files.len().to_string());

    printer.plain("");
    for file in &report.files {
        let label = file.path.as_deref().unwrap_or(file.target.as_str());
        let status = match file.status {
            FileStatus::Preview => "preview",
            FileStatus::Migrated => "migrated",
            FileStatus::AlreadyMigrated => "already-migrated",
            FileStatus::NeedsMigration => "needs-migration",
            FileStatus::Unsupported => "unsupported",
            FileStatus::Error => "error",
        };
        let mut summary = format!("{}  status={status}", escape_terminal(label, 512));
        if let Some(helper) = &file.helper {
            summary.push_str(&format!("  helper={helper}"));
        }
        if let Some(provider) = &file.provider {
            summary.push_str(&format!("  provider={provider}"));
        }
        if let Some(unit_id) = &file.unit_id {
            summary.push_str(&format!("  unit={}", escape_terminal(unit_id, 128)));
        }
        if let Some(version) = &file.version {
            summary.push_str(&format!("  version={}", escape_terminal(version, 64)));
        }
        printer.plain(&summary);
        if let Some(error) = &file.error {
            printer.error(&format!("  {}", escape_terminal(error, 1024)));
        }
        for warning in &file.warnings {
            printer.warning(&format!("  {}", escape_terminal(warning, 1024)));
        }
    }

    if !report.patch.is_empty() && report.mode == "preview" {
        printer.plain("");
        printer.header("Patch");
        for line in report.patch.lines() {
            printer.plain(&escape_terminal(line, 4096));
        }
    }
}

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
