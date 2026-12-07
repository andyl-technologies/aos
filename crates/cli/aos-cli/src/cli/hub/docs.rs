//! Arguments for `aos hub docs` subcommands.

use std::path::PathBuf;

use clap::Subcommand;

use super::{HubAccessArgs, HubPaginationArgs};
use crate::cli::{HubReviewedApplyArgs, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubDocumentationCmd {
    /// Browse native operation declarations across one release
    Abilities {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        release: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// Submit a checked desired graph and optional reporter result assertions
    Report {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Native desired package transaction
        #[arg(long)]
        transaction: PathBuf,
        /// Independent expected digest of the native transaction
        #[arg(long)]
        expected_digest: Option<String>,
        /// Optional reporter assertions of named native effect results
        #[arg(long)]
        outputs: Option<PathBuf>,
        /// Registry containing the authenticated package reference
        #[arg(long)]
        registry: String,
        /// Release pin for the package reference
        #[arg(long)]
        release: Option<String>,
        /// Package whose planned exports will be reported
        #[arg(long)]
        package: String,
        /// Exact package version
        #[arg(long)]
        version: String,
        /// Exact package platform
        #[arg(long)]
        platform: String,
        /// Enrolled deployment reporter slot
        #[arg(long)]
        deployment: String,
        /// Next strictly increasing sequence for this reporter slot
        #[arg(long)]
        sequence: u64,
        /// Current enrollment resource version of this reporter slot
        #[arg(long)]
        reporter_resource_version: u64,
        /// Report lifetime in seconds, at most 300
        #[arg(long, default_value_t = 60)]
        valid_for_seconds: u64,
    },
    /// Search package documentation
    Search {
        #[command(flatten)]
        access: HubAccessArgs,
        query: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        kind: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Fetch one exact package documentation object
    Package {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// List or select an exact typed option
    Option {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long = "type")]
        option_type: Option<String>,
        #[arg(long)]
        extensible: Option<bool>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Compare two package documentation versions
    Compare {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        platform: String,
    },
    /// Verify and write one exact canonical documentation object
    Fetch {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Print the canonical browser URL for one package
    Open {
        #[command(flatten)]
        access: HubAccessArgs,
        package: String,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        platform: Option<String>,
    },
    /// Configure ability deployment reporters and inspect reported overlays
    Reporter {
        #[command(subcommand)]
        command: HubDocumentationReporterCmd,
    },
}

#[derive(Subcommand)]
pub enum HubDocumentationReporterCmd {
    /// Configure an ability deployment reporter slot through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDocumentationReporterConfigureCmd,
    },
    /// Fetch one reported package ability deployment overlay
    Overlay {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        deployment: String,
        #[arg(long)]
        registry_commit: String,
        #[arg(long)]
        package: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        platform: String,
    },
}

#[derive(Subcommand)]
pub enum HubDocumentationReporterConfigureCmd {
    /// Create and print an immutable ability-deployment-reporter configuration plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        #[arg(long)]
        registry: String,
        #[arg(long)]
        deployment: String,
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: String,
        #[arg(long)]
        principal: String,
        #[arg(long, default_value_t = true)]
        enabled: bool,
        #[arg(long)]
        disabled: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed ability-deployment-reporter configuration plan
    Apply(HubReviewedApplyArgs),
}
