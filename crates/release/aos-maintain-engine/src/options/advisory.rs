//! Dependency advisory subcommand options (`aos maintain advisory ...`).

use std::path::PathBuf;

/// Wrapper for advisory subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryArgs {
    /// Selected advisory subcommand.
    #[cfg_attr(feature = "clap", command(subcommand))]
    pub command: MaintainAdvisoryCommand,
}

/// Dependency advisory subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum MaintainAdvisoryCommand {
    /// Summarize advisory snapshot freshness, native inventory, exceptions, and cached findings
    Status(MaintainAdvisoryStatusArgs),
    /// Run live advisory freshness, exception, native-inventory, and gate verification
    Check(MaintainAdvisoryCheckArgs),
    /// Scan SBOM or native-inventory packages against offline reports or live OSV/GHSA databases
    Scan(MaintainAdvisoryScanArgs),
    /// Recompute native inventory versions and patch SHA-256 digests from repository files
    RefreshInventory(MaintainAdvisoryRefreshInventoryArgs),
    /// Validate or update advisory snapshot metadata in security/advisories/snapshot.json
    RefreshSnapshot(MaintainAdvisoryRefreshSnapshotArgs),
    /// Generate a canonical release advisory-disposition.json bound to a plan and SBOM
    GenerateDisposition(MaintainAdvisoryGenerateDispositionArgs),
    /// Verify an existing advisory-disposition.json offline against a plan and SBOM
    VerifyDisposition(MaintainAdvisoryVerifyDispositionArgs),
}

/// Options for `advisory status`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryStatusArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
}

/// Options for `advisory check`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryCheckArgs {
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Run offline checks only without invoking `nix-build -A checks.advisories`
    #[cfg_attr(feature = "clap", arg(long))]
    pub offline: bool,
}

/// Options for `advisory scan`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryScanArgs {
    /// Path to an SPDX JSON SBOM (defaults to security/advisories/native-inventory.json)
    #[cfg_attr(feature = "clap", arg(long, value_name = "SPDX_JSON"))]
    pub sbom: Option<PathBuf>,
    /// Query live OSV (and optional GHSA) advisory APIs
    #[cfg_attr(feature = "clap", arg(long))]
    pub live: bool,
    /// Override the OSV API base URL (default: <https://api.osv.dev>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "live",
            help = "Override the OSV API base URL (default: https://api.osv.dev)"
        )
    )]
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in live mode
    #[cfg_attr(feature = "clap", arg(long, requires = "live"))]
    pub ghsa: bool,
    /// Override the GitHub Advisory API base URL (default: <https://api.github.com>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "ghsa",
            help = "Override the GitHub Advisory API base URL (default: https://api.github.com)"
        )
    )]
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Evaluate an offline OSV JSON report alongside local advisory files
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub osv_report: Option<PathBuf>,
    /// Write an OSV-format JSON report consumable by `generate-disposition --osv-report`
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub output: Option<PathBuf>,
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
}

/// Options for `advisory refresh-inventory`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryRefreshInventoryArgs {
    /// Report native inventory drift and fail without modifying files
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
}

/// Options for `advisory refresh-snapshot`.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryRefreshSnapshotArgs {
    /// Target UTC calendar date for `generated_on` (YYYY-MM-DD; defaults to today)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Update `rustsec_revision` to this 40-character lowercase hex Git commit SHA
    #[cfg_attr(feature = "clap", arg(long, value_name = "COMMIT"))]
    pub rustsec_rev: Option<String>,
    /// Override `maximum_age_days` (1..=90)
    #[cfg_attr(feature = "clap", arg(long, value_name = "DAYS"))]
    pub maximum_age_days: Option<i64>,
    /// Validate snapshot metadata and drift without modifying snapshot.json
    #[cfg_attr(feature = "clap", arg(long))]
    pub check: bool,
}

/// Options for `advisory generate-disposition`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryGenerateDispositionArgs {
    /// Path to the canonical release plan JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "PLAN_JSON"))]
    pub plan: PathBuf,
    /// Path to the canonical SPDX release SBOM JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "SBOM_SPDX_JSON"))]
    pub sbom: PathBuf,
    /// Destination path for the canonical advisory-disposition.json
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub output: PathBuf,
    /// Override the evaluation UTC calendar date (YYYY-MM-DD)
    #[cfg_attr(feature = "clap", arg(long, value_name = "YYYY-MM-DD"))]
    pub today: Option<String>,
    /// Optional external OSV scan report JSON to merge into the disposition
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub osv_report: Option<PathBuf>,
    /// Query live OSV advisories for SBOM packages before generating the disposition
    #[cfg_attr(feature = "clap", arg(long))]
    pub live: bool,
    /// Override the OSV API base URL for `--live` (default: <https://api.osv.dev>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "live",
            help = "Override the OSV API base URL for `--live` (default: https://api.osv.dev)"
        )
    )]
    pub osv_url: Option<String>,
    /// Also query the GitHub Advisory Database in `--live` mode
    #[cfg_attr(feature = "clap", arg(long, requires = "live"))]
    pub ghsa: bool,
    /// Override the GitHub Advisory API base URL (default: <https://api.github.com>).
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            value_name = "URL",
            requires = "ghsa",
            help = "Override the GitHub Advisory API base URL (default: https://api.github.com)"
        )
    )]
    pub ghsa_url: Option<String>,
    /// Environment variable holding an optional read-only GitHub token for `--ghsa`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Allow writing a draft disposition even when unresolved advisories remain
    #[cfg_attr(feature = "clap", arg(long))]
    pub allow_unresolved: bool,
    /// Authority identifier recorded in the generated disposition
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "release-security-review", value_name = "ID")
    )]
    pub authority: String,
}

/// Options for `advisory verify-disposition`.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAdvisoryVerifyDispositionArgs {
    /// Path to the canonical release plan JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "PLAN_JSON"))]
    pub plan: PathBuf,
    /// Path to the canonical SPDX release SBOM JSON
    #[cfg_attr(feature = "clap", arg(long, value_name = "SBOM_SPDX_JSON"))]
    pub sbom: PathBuf,
    /// Path to the advisory-disposition.json to verify
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub disposition: PathBuf,
}
