//! Arguments for `aos hub org`, project, and webhook subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubAuditCmd, HubPaginationArgs, ReviewedCmd};
use crate::cli::{
    HubIdentityProviderCmd, HubInvitationCmd, HubOrgMemberCmd, HubOrganizationDomainCmd,
    HubReviewedPlanArgs, HubServiceAccountCmd,
};

#[derive(Subcommand)]
pub enum HubProjectCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one project by materialized path
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[arg(long, default_value = "")]
        path: String,
    },
    /// Create a project through immutable review
    Create {
        #[command(subcommand)]
        command: HubProjectCreateCmd,
    },
    /// Delete an empty project through immutable review
    Delete {
        #[command(subcommand)]
        command: HubProjectDeleteCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubProjectCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long, default_value = "")]
    pub path: String,
    #[arg(long)]
    pub name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubProjectCreateCmd = ReviewedCmd<HubProjectCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubProjectDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long, default_value = "")]
    pub path: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubProjectDeleteCmd = ReviewedCmd<HubProjectDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubWebhookCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Create a webhook through immutable review
    Create {
        #[command(subcommand)]
        command: HubWebhookCreateCmd,
    },
    /// Delete a webhook through immutable review
    Delete {
        #[command(subcommand)]
        command: HubWebhookDeleteCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubWebhookCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long)]
    pub url: String,
    /// Subscribe to one supported event; repeat, or omit to receive all.
    #[arg(long = "event")]
    pub events: Vec<String>,
    /// Use this immutable operator-managed secret-provider version.
    #[arg(long)]
    pub secret_version_ref: String,
    /// Require the resolved signing secret to have this SHA-256 digest.
    #[arg(long)]
    pub credential_fingerprint: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubWebhookCreateCmd = ReviewedCmd<HubWebhookCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubWebhookDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub id: i64,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubWebhookDeleteCmd = ReviewedCmd<HubWebhookDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubOrgCmd {
    /// List visible organizations
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one organization
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
    },
    /// Create an organization through immutable review
    Create {
        #[command(subcommand)]
        command: HubOrgCreateCmd,
    },
    /// Update organization profile metadata through immutable review
    Update {
        #[command(subcommand)]
        command: HubOrgUpdateCmd,
    },
    /// Delete an organization through immutable review
    Delete {
        #[command(subcommand)]
        command: HubOrgDeleteCmd,
    },
    /// Manage organization topology defaults
    TopologyDefaults {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsCmd,
    },
    /// Manage projects owned by an organization
    Project {
        #[command(subcommand)]
        command: HubProjectCmd,
    },
    /// Inspect the organization's audit log
    Audit {
        #[command(subcommand)]
        command: HubAuditCmd,
    },
    /// Manage organization webhooks
    Webhook {
        #[command(subcommand)]
        command: HubWebhookCmd,
    },
    /// Manage organization memberships
    Member {
        #[command(subcommand)]
        command: HubOrgMemberCmd,
    },
    /// Manage organization-owned service accounts
    ServiceAccount {
        #[command(subcommand)]
        command: HubServiceAccountCmd,
    },
    /// Manage organization invitations
    Invitation {
        #[command(subcommand)]
        command: HubInvitationCmd,
    },
    /// Manage the organization OIDC identity provider
    IdentityProvider {
        #[command(subcommand)]
        command: HubIdentityProviderCmd,
    },
    /// Manage organization email-domain claims
    Domain {
        #[command(subcommand)]
        command: HubOrganizationDomainCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubOrgCreatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    #[arg(long)]
    pub slug: String,
    #[arg(long)]
    pub display_name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubOrgCreateCmd = ReviewedCmd<HubOrgCreatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubOrgUpdatePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Organization slug
    pub org: String,
    /// Replace the display name
    #[arg(long)]
    pub display_name: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubOrgUpdateCmd = ReviewedCmd<HubOrgUpdatePlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubOrgDeletePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubOrgDeleteCmd = ReviewedCmd<HubOrgDeletePlanArgs>;

#[derive(Subcommand)]
pub enum HubOrgTopologyDefaultsCmd {
    /// Show exact organization topology defaults
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
    },
    /// Set one or more topology defaults through immutable review
    Set {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsSetCmd,
    },
    /// Clear one or more topology defaults through immutable review
    Clear {
        #[command(subcommand)]
        command: HubOrgTopologyDefaultsClearCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubOrgTopologyDefaultsSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long)]
    pub binding: Option<String>,
    #[arg(long)]
    pub domain: Option<String>,
    #[arg(long)]
    pub endpoint: Option<String>,
    #[arg(long)]
    pub gateway: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubOrgTopologyDefaultsSetCmd = ReviewedCmd<HubOrgTopologyDefaultsSetPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubOrgTopologyDefaultsClearPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long)]
    pub binding: bool,
    #[arg(long)]
    pub domain: bool,
    #[arg(long)]
    pub endpoint: bool,
    #[arg(long)]
    pub gateway: bool,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubOrgTopologyDefaultsClearCmd = ReviewedCmd<HubOrgTopologyDefaultsClearPlanArgs>;
