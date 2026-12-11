//! Local package assessment subcommand options (`aos maintain assess ...`).

use std::path::PathBuf;

/// Top-level options for local package assessment subcommands.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessArgs {
    /// Selected assessment subcommand.
    #[cfg_attr(feature = "clap", command(subcommand))]
    pub command: MaintainAssessCommand,
}

/// Selected local package assessment subcommand.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Subcommand))]
pub enum MaintainAssessCommand {
    /// Evaluate update currency and vulnerability advisories across local packages
    Run(Box<MaintainAssessRunArgs>),
    /// Reproduce and verify an assessment offline from a portable evidence bundle
    Reproduce(MaintainAssessReproduceArgs),
    /// Show the latest locally retained package assessment summary
    Status(MaintainAssessStatusArgs),
}

/// Options for running a local package assessment.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessRunArgs {
    /// Restrict assessment to one or more explicit update unit IDs
    #[cfg_attr(feature = "clap", arg(long = "unit", value_name = "UNIT"))]
    pub units: Vec<String>,
    /// Comma-separated profiles to evaluate: updates, vulnerabilities, or all
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "all", value_name = "PROFILES")
    )]
    pub profile: String,
    /// Comma-separated automation gate conditions returning exit code 20: updates, vulnerabilities, coverage
    #[cfg_attr(feature = "clap", arg(long, value_name = "CONDITIONS"))]
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities` (low, medium, high, critical)
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "low", value_name = "SEVERITY")
    )]
    pub min_severity: String,
    /// Evaluate without network requests; missing observations stay explicitly unassessed
    #[cfg_attr(feature = "clap", arg(long))]
    pub offline: bool,
    /// Freshness window in seconds before cached observations become stale
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value_t = 86_400, value_name = "SECONDS")
    )]
    pub freshness_seconds: u64,
    /// Evaluate one explicit Nix target platform
    #[cfg_attr(
        feature = "clap",
        arg(long, visible_alias = "system", value_name = "PLATFORM")
    )]
    pub target: Option<String>,
    /// Environment variable holding an optional read-only GitHub token
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "AOS_GITHUB_READ_TOKEN", value_name = "NAME")
    )]
    pub token_env: String,
    /// Override OSV API base URL
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "https://api.osv.dev", value_name = "URL")
    )]
    pub osv_url: String,
    /// Override NVD CVE API v2 base URL
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            default_value = "https://services.nvd.nist.gov/rest/json/cves/2.0",
            value_name = "URL"
        )
    )]
    pub nvd_url: String,
    /// Override CISA KEV catalog URL
    #[cfg_attr(
        feature = "clap",
        arg(
            long,
            default_value = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            value_name = "URL"
        )
    )]
    pub kev_url: String,
    /// Write a self-contained offline evidence bundle to this path
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub export_bundle: Option<PathBuf>,
    /// Write a portable update handoff intent document to this path
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub export_intent: Option<PathBuf>,
}

/// Options for reproducing a saved assessment bundle offline.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessReproduceArgs {
    /// Path to an `aos.assessment-bundle/v1` JSON file
    #[cfg_attr(feature = "clap", arg(long, value_name = "PATH"))]
    pub bundle: PathBuf,
    /// Comma-separated automation gate conditions returning exit code 20
    #[cfg_attr(feature = "clap", arg(long, value_name = "CONDITIONS"))]
    pub fail_on: Option<String>,
    /// Minimum severity matched by `--fail-on vulnerabilities`
    #[cfg_attr(
        feature = "clap",
        arg(long, default_value = "low", value_name = "SEVERITY")
    )]
    pub min_severity: String,
}

/// Options for viewing the latest retained local assessment summary.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct MaintainAssessStatusArgs {
    /// Restrict output to one or more explicit update unit IDs
    #[cfg_attr(feature = "clap", arg(long = "unit", value_name = "UNIT"))]
    pub units: Vec<String>,
}
