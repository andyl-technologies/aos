//! Arguments for Hub authentication profiles, audit logs, config, pins, and operations.

use clap::Subcommand;

use super::{HubAccessArgs, HubOperationArgs, HubPaginationArgs};

#[derive(Subcommand)]
pub enum HubProfileCmd {
    /// List stored local Hub profiles
    List,
    /// Show metadata for one stored Hub profile or the active profile
    Show {
        /// Hub base URL; defaults to the active profile
        origin: Option<String>,
    },
    /// Select the default active Hub profile
    Use {
        /// Hub base URL of a stored profile
        origin: String,
    },
    /// Remove a stored Hub profile locally without contacting the Hub
    Remove {
        /// Hub base URL of the stored profile to remove
        origin: String,
    },
}

#[derive(Subcommand)]
pub enum HubPinResolutionCmd {
    /// Print a ready-to-edit pin-resolution JSON template
    Template,
}

#[derive(Subcommand)]
pub enum HubAuditCmd {
    /// List audit log entries for an organization or explicit scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Organization slug to audit
        #[arg(conflicts_with = "scope", required_unless_present = "scope")]
        org: Option<String>,
        /// Canonical scope key (for example instance or org:<id>)
        #[arg(long, conflicts_with = "org", required_unless_present = "org")]
        scope: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubConfigCmd {
    Changesets {
        #[command(flatten)]
        access: HubAccessArgs,
        #[arg(long, default_value = "")]
        scope: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        change_id: String,
    },
    Log {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Diff {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    ChangeRequests {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubOperationCmd {
    /// Show one operation
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
    },
    /// List operations for one target or authorization scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Qualified target, for example registry:andyl/main or cache:andyl/shared
        #[arg(
            long,
            value_name = "KIND:ID",
            conflicts_with = "scope",
            required_unless_present = "scope"
        )]
        target: Option<String>,
        /// Immutable scope, including all descendant-owned operations
        #[arg(
            long,
            value_name = "SCOPE",
            conflicts_with = "target",
            required_unless_present = "target"
        )]
        scope: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Watch an operation until terminal or timeout
    Watch {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        timeout: Option<String>,
    },
    /// Request best-effort cancellation
    Cancel {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        if_version: Option<String>,
    },
    /// Retry a retryable terminal operation
    Retry {
        #[command(flatten)]
        access: HubAccessArgs,
        operation_id: String,
        #[arg(long)]
        if_version: Option<String>,
        #[command(flatten)]
        operation: HubOperationArgs,
    },
}
