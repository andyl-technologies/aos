//! Arguments for `aos hub maintain` — package assessment, scan, alert, schedule,
//! and disposition commands over the Hub Connect API.

use clap::Subcommand;

use super::{HubAccessArgs, HubPaginationArgs};

#[derive(Subcommand)]
pub enum HubMaintainCmd {
    /// Show latest per-subject package assessment heads for a registry
    Status {
        /// Registry canonical slug (e.g. `acme/os`)
        registry: String,
        /// Optional profile filter (`updates` or `vulnerabilities`)
        #[arg(long)]
        profile: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Inspect one committed assessment result by scan ID or digest
    Get {
        /// Registry canonical slug
        registry: String,
        /// Scan identifier
        #[arg(long, conflicts_with = "digest")]
        scan_id: Option<String>,
        /// Canonical SHA-256 assessment digest
        #[arg(long, conflicts_with = "scan_id")]
        digest: Option<String>,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Request, inspect, list, cancel, or retry Hub assessment scans
    Scan {
        #[command(subcommand)]
        command: HubMaintainScanCmd,
    },
    /// List and acknowledge Hub assessment alerts
    Alerts {
        #[command(subcommand)]
        command: HubMaintainAlertCmd,
    },
    /// Manage recurring Hub assessment schedules
    Schedules {
        #[command(subcommand)]
        command: HubMaintainScheduleCmd,
    },
    /// Manage reviewed Hub security dispositions
    Dispositions {
        #[command(subcommand)]
        command: HubMaintainDispositionCmd,
    },
}

#[derive(Subcommand)]
pub enum HubMaintainScanCmd {
    /// Plan and submit a new package assessment scan
    Request {
        /// Registry canonical slug
        registry: String,
        /// Comma-separated profiles (`updates`, `vulnerabilities`, or `all`)
        #[arg(long, default_value = "all")]
        profile: String,
        /// Poll until the scan reaches a terminal state
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when `--wait` is set
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Inspect one scan receipt, optionally waiting for completion
    Get {
        /// Registry canonical slug
        registry: String,
        /// Scan identifier
        scan_id: String,
        /// Poll until the scan reaches a terminal state
        #[arg(long)]
        wait: bool,
        /// Maximum seconds to wait when `--wait` is set
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// List scan receipts newest-first
    List {
        /// Registry canonical slug
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Cancel a queued or running scan
    Cancel {
        /// Registry canonical slug
        registry: String,
        /// Scan identifier
        scan_id: String,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Retry a prior scan using its pinned inventory and profiles
    Retry {
        /// Registry canonical slug
        registry: String,
        /// Scan identifier
        scan_id: String,
        #[command(flatten)]
        access: HubAccessArgs,
    },
}

#[derive(Subcommand)]
pub enum HubMaintainAlertCmd {
    /// List assessment alerts for a registry
    List {
        /// Registry canonical slug
        registry: String,
        /// Optional state filter (`open`, `acknowledged`, or `resolved`)
        #[arg(long)]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Acknowledge an active alert at its exact revision
    Ack {
        /// Registry canonical slug
        registry: String,
        /// Alert identifier
        alert_id: String,
        /// Exact current alert revision for optimistic concurrency
        #[arg(long)]
        revision: i64,
        /// Optional triage note
        #[arg(long)]
        note: Option<String>,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
}

#[derive(Subcommand)]
pub enum HubMaintainScheduleCmd {
    /// List recurring schedules for a registry
    List {
        /// Registry canonical slug
        registry: String,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Create or update a named recurring schedule
    Set {
        /// Registry canonical slug
        registry: String,
        /// Unique schedule name
        name: String,
        /// Interval in seconds (300..=2592000)
        #[arg(long)]
        interval: i64,
        /// Comma-separated profiles (`updates`, `vulnerabilities`, or `all`)
        #[arg(long, default_value = "all")]
        profile: String,
        /// Create or update the schedule in disabled state
        #[arg(long)]
        disabled: bool,
        /// Optional service account ID whose scan authority is checked at run time
        #[arg(long)]
        service_account_id: Option<i64>,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Delete a recurring schedule
    Delete {
        /// Registry canonical slug
        registry: String,
        /// Schedule identifier
        schedule_id: String,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
}

#[derive(Subcommand)]
pub enum HubMaintainDispositionCmd {
    /// List reviewed security dispositions for a registry
    List {
        /// Registry canonical slug
        registry: String,
        /// Show only active non-revoked, unexpired dispositions
        #[arg(long)]
        active_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Record a time-bounded security disposition
    Create {
        /// Registry canonical slug
        registry: String,
        /// Target subject reference (e.g. `unit:zlib-1`)
        #[arg(long)]
        subject: String,
        /// Primary or alias advisory identifier
        #[arg(long)]
        advisory: String,
        /// Decision: `not-affected`, `mitigated`, or `accepted-risk`
        #[arg(long)]
        decision: String,
        /// Human justification for the review
        #[arg(long)]
        justification: String,
        /// Exclusive expiry Unix timestamp
        #[arg(long)]
        expires_at: i64,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Revoke an active security disposition
    Revoke {
        /// Registry canonical slug
        registry: String,
        /// Disposition identifier
        disposition_id: String,
        /// Return the reviewed plan without applying it
        #[arg(long)]
        plan_only: bool,
        #[command(flatten)]
        access: HubAccessArgs,
    },
}
