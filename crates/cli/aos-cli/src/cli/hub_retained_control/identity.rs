//! Retained-control command definitions for Hub identity, membership, domains, and access tokens.

use clap::{Args, Subcommand};

use super::super::{HubAccessArgs, HubPaginationArgs};
use super::{HubReviewedApplyArgs, HubReviewedPlanArgs};

#[derive(Subcommand)]
pub enum HubServiceAccountCmd {
    /// List an organization's service accounts.
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one service account.
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        name: String,
    },
    /// Create a service account through immutable review.
    Create {
        #[command(subcommand)]
        command: HubServiceAccountCreateCmd,
    },
    /// Rename a service account through immutable review.
    Update {
        #[command(subcommand)]
        command: HubServiceAccountUpdateCmd,
    },
    /// Delete a service account through immutable review.
    Delete {
        #[command(subcommand)]
        command: HubServiceAccountDeleteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubServiceAccountUpdateCmd {
    /// Create and print an immutable rename plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        name: String,
        #[arg(long)]
        new_name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed rename plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubServiceAccountDeleteCmd {
    /// Create and print an immutable deletion plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        name: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed deletion plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubServiceAccountCreateCmd {
    /// Create and print an immutable service-account plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Owning organization slug.
        org: String,
        /// Service-account name.
        name: String,
        /// Require this organization revision when supplied.
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed service-account plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInvitationCmd {
    /// List invitation history for an organization.
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one invitation without its acceptance secret.
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        invitation_id: i64,
    },
    /// Create a pending invitation through immutable review.
    Create {
        #[command(subcommand)]
        command: HubInvitationCreateCmd,
    },
    /// Cancel a pending invitation through immutable review.
    Cancel {
        #[command(subcommand)]
        command: HubInvitationCancelCmd,
    },
    /// Accept an invitation as the signed-in user.
    Accept {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[arg(long, env = "AOS_INVITATION_SECRET", hide_env_values = true)]
        secret: String,
    },
}

#[derive(Subcommand)]
pub enum HubIdentityProviderCmd {
    /// Show the redacted identity-provider configuration.
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
    },
    /// Create or replace the identity-provider configuration.
    Set {
        #[command(subcommand)]
        command: Box<HubIdentityProviderSetCmd>,
    },
    /// Remove the identity-provider configuration.
    Remove {
        #[command(subcommand)]
        command: HubIdentityProviderRemoveCmd,
    },
}

/// Arguments for planning an organization identity-provider replacement.
#[derive(Args, Debug, Clone)]
pub struct HubIdentityProviderSetPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub org: String,
    #[arg(long)]
    pub issuer: String,
    #[arg(long)]
    pub authorization_endpoint: String,
    #[arg(long)]
    pub token_endpoint: String,
    #[arg(long)]
    pub jwks_uri: String,
    #[arg(long)]
    pub client_id: String,
    #[arg(long, env = "AOS_OIDC_CLIENT_SECRET", hide_env_values = true)]
    pub client_secret: Option<String>,
    #[arg(long, conflicts_with = "client_secret")]
    pub clear_client_secret: bool,
    #[arg(long, default_value = "openid email profile")]
    pub scopes: String,
    #[arg(long)]
    pub groups_claim: Option<String>,
    #[arg(long, default_value = "{}")]
    pub role_map_json: String,
    #[arg(long)]
    pub allow_jit: bool,
    #[arg(long)]
    pub enforce_sso: bool,
    #[arg(long, default_value = "viewer")]
    pub default_role: String,
    #[arg(long, value_name = "VERSION_OR_ABSENT")]
    pub if_version: String,
}

#[derive(Subcommand)]
pub enum HubIdentityProviderSetCmd {
    /// Create and print an immutable replacement plan.
    Plan(Box<HubIdentityProviderSetPlanArgs>),
    /// Apply an exact previously reviewed replacement plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubIdentityProviderRemoveCmd {
    /// Create and print an immutable removal plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed removal plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrganizationDomainCmd {
    /// List claimed domains for an organization.
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one claimed domain and its TXT challenge.
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        org: String,
        domain: String,
    },
    /// Claim a domain or rotate its challenge.
    Claim {
        #[command(subcommand)]
        command: HubOrganizationDomainClaimCmd,
    },
    /// Verify a domain's reviewed TXT challenge.
    Verify {
        #[command(subcommand)]
        command: HubOrganizationDomainVerifyCmd,
    },
    /// Release a claimed domain.
    Release {
        #[command(subcommand)]
        command: HubOrganizationDomainReleaseCmd,
    },
}

#[derive(Subcommand)]
pub enum HubOrganizationDomainClaimCmd {
    /// Create and print an immutable claim plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        domain: String,
        #[arg(long, value_name = "VERSION_OR_ABSENT")]
        if_version: String,
    },
    /// Apply an exact previously reviewed claim plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrganizationDomainVerifyCmd {
    /// Create and print an immutable DNS verification plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        domain: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Resolve DNS and apply an exact reviewed verification plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubOrganizationDomainReleaseCmd {
    /// Create and print an immutable release plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        domain: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed release plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInvitationCreateCmd {
    /// Create and print an immutable invitation plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        email: String,
        #[arg(long, value_name = "STABLE_SCOPE")]
        scope: String,
        #[arg(long)]
        role: String,
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<i64>,
    },
    /// Apply an exact previously reviewed invitation plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubInvitationCancelCmd {
    /// Create and print an immutable cancellation plan.
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        org: String,
        invitation_id: i64,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed cancellation plan.
    Apply(HubReviewedApplyArgs),
}

/// Organization membership queries and reviewed mutations.
#[derive(Subcommand)]
pub enum HubOrgMemberCmd {
    /// List direct membership grants at one authorization scope.
    List {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Canonical instance, organization, or registry scope.
        #[arg(long)]
        scope: String,
        /// Optional principal kind filter (`user` or `service_account`).
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: Option<String>,
        /// Result pagination.
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one direct membership grant.
    Show {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Principal kind (`user` or `service_account`).
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: String,
        /// Stable principal reference.
        #[arg(long)]
        principal: String,
        /// Canonical instance, organization, or registry scope.
        #[arg(long)]
        scope: String,
    },
    /// Replace a direct membership role through immutable review.
    SetRole {
        #[command(subcommand)]
        command: HubMembershipSetRoleCmd,
    },
    /// Remove a direct membership grant through immutable review.
    Remove {
        #[command(subcommand)]
        command: HubMembershipRemoveCmd,
    },
}

/// Explicit plan/apply flow for replacing a membership role.
#[derive(Subcommand)]
pub enum HubMembershipSetRoleCmd {
    /// Create and print an immutable membership plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Principal kind (`user` or `service_account`).
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: String,
        /// Stable principal reference.
        #[arg(long)]
        principal: String,
        /// Canonical instance, organization, or registry scope.
        #[arg(long)]
        scope: String,
        /// Replacement role.
        #[arg(long, value_parser = ["owner", "admin", "maintainer", "developer", "viewer"])]
        role: String,
        /// Require this exact current membership revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed membership plan.
    Apply(HubReviewedApplyArgs),
}

/// Explicit plan/apply flow for removing a membership grant.
#[derive(Subcommand)]
pub enum HubMembershipRemoveCmd {
    /// Create and print an immutable membership-removal plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Principal kind (`user` or `service_account`).
        #[arg(long, value_parser = ["user", "service_account"])]
        principal_kind: String,
        /// Stable principal reference.
        #[arg(long)]
        principal: String,
        /// Canonical instance, organization, or registry scope.
        #[arg(long)]
        scope: String,
        /// Require this exact current membership revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed membership-removal plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubAccessTokenCmd {
    /// List token metadata without secret material.
    List {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Canonical live authorization scope.
        scope: String,
        /// Result pagination.
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Issue a token through immutable review.
    Issue {
        #[command(subcommand)]
        command: HubAccessTokenIssueCmd,
    },
    /// Retire one token generation through immutable review.
    Retire {
        #[command(subcommand)]
        command: HubAccessTokenRetireCmd,
    },
}

#[derive(Subcommand)]
pub enum HubAccessTokenIssueCmd {
    /// Create and print an immutable token-issuance plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Canonical live authorization scope.
        scope: String,
        /// Token owner (`user:EMAIL` or `service_account:ORG/NAME`).
        #[arg(long)]
        owner: String,
        /// Grant one native permission verb; repeat for multiple permissions.
        #[arg(long = "permission", required = true)]
        permissions: Vec<String>,
        /// Optional token lifetime in seconds.
        #[arg(long)]
        ttl_secs: Option<i64>,
        /// Record a non-secret purpose for this token.
        #[arg(long)]
        comment: Option<String>,
        /// Require this token-owner grant revision when supplied.
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed token-issuance plan.
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubAccessTokenRetireCmd {
    /// Create and print an immutable token-retirement plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Stable token generation identity.
        token_id: String,
        /// Require this exact current token lifecycle revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed token-retirement plan.
    Apply(HubReviewedApplyArgs),
}
