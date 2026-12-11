//! Domain types, constants, and report models for `aos maintain migrate`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use serde::Serialize;

use crate::options::MaintainMigrateRisk;

pub(super) const MIGRATE_CLI_SCHEMA: &str = "aos.maintain.migrate/v1";
pub(super) const MAX_RECIPE_BYTES: u64 = 4 * 1024 * 1024;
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
    pub(super) fn parse(raw: &str) -> Result<Self> {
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

    pub(super) fn stream_label(self) -> String {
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

    pub(super) fn repository(&self) -> Option<&str> {
        match self {
            Self::GithubReleases { repository, .. } | Self::GithubTags { repository, .. } => {
                Some(repository.as_str())
            }
            Self::GoReleases => None,
        }
    }

    pub(super) fn upstream_id(&self, version: &str) -> String {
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

pub(super) struct ResolvedTarget {
    pub(super) relative: String,
    pub(super) absolute: PathBuf,
}

pub(super) const fn risk_name(risk: MaintainMigrateRisk) -> &'static str {
    match risk {
        MaintainMigrateRisk::Low => "low",
        MaintainMigrateRisk::Normal => "normal",
        MaintainMigrateRisk::High => "high",
        MaintainMigrateRisk::Critical => "critical",
    }
}

pub(super) fn summarize_provider(files: &[FileMigrationRecord]) -> Option<String> {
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
