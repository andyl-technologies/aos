//! Live retained-control command hierarchy for `aos hub`.
//!
//! Retained mutations deliberately expose separate `plan` and `apply`
//! subcommands. Planning owns every mutable semantic input; applying accepts
//! only the immutable plan identity, its effect-manifest confirmation, and a
//! caller-supplied idempotency key.

mod identity;
mod signing_keys;

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubOperationArgs};

pub use identity::{
    HubAccessTokenCmd, HubAccessTokenIssueCmd, HubAccessTokenRetireCmd, HubIdentityProviderCmd,
    HubIdentityProviderRemoveCmd, HubIdentityProviderSetCmd, HubIdentityProviderSetPlanArgs,
    HubInvitationCancelCmd, HubInvitationCmd, HubInvitationCreateCmd, HubMembershipRemoveCmd,
    HubMembershipSetRoleCmd, HubOrgMemberCmd, HubOrganizationDomainClaimCmd,
    HubOrganizationDomainCmd, HubOrganizationDomainReleaseCmd, HubOrganizationDomainVerifyCmd,
    HubServiceAccountCmd, HubServiceAccountCreateCmd, HubServiceAccountDeleteCmd,
    HubServiceAccountUpdateCmd,
};
pub use signing_keys::{
    HubSigningKeyCmd, HubSigningKeyEnrollCmd, HubSigningKeyRetireCmd, HubSigningKeyRotateCmd,
    HubSigningKeyUsageCmd,
};

/// One deployment-wide retained settings section.
#[derive(Subcommand)]
pub enum HubInstanceSettingsSectionCmd {
    /// Show the current effective settings and exact revision.
    Show {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
    },
    /// Update this section through immutable review.
    Update {
        #[command(subcommand)]
        command: HubInstanceSettingsMutationCmd,
    },
}

/// Arguments shared by every retained-control apply command.
#[derive(Args, Debug, Clone)]
pub struct HubReviewedApplyArgs {
    /// Hub connection and authentication.
    #[command(flatten)]
    pub access: HubAccessArgs,
    /// Apply this exact immutable plan.
    #[arg(long, value_name = "ID")]
    pub plan_id: String,
    /// Confirm the exact reviewed effect manifest.
    #[arg(long, value_name = "HASH")]
    pub confirm_hash: String,
    /// Stable key reused for every retry of this apply (auto-generated when omitted).
    #[arg(long, value_name = "KEY")]
    pub idempotency_key: Option<String>,
    /// Confirm non-interactive application.
    #[arg(long)]
    pub yes: bool,
}

impl HubReviewedApplyArgs {
    /// Returns the explicit `--idempotency-key` or derives a deterministic key
    /// from the sealed `(plan_id, confirm_hash)` pair.
    #[must_use]
    pub fn resolved_idempotency_key(&self) -> String {
        self.idempotency_key.clone().unwrap_or_else(|| {
            crate::commands::hub::mutation::deterministic_apply_idempotency_key(
                &self.plan_id,
                &self.confirm_hash,
            )
        })
    }
}

/// Arguments shared by reviewed apply commands that start a Hub operation.
#[derive(Args, Debug, Clone)]
pub struct HubReviewedOperationApplyArgs {
    /// Sealed plan confirmation and retry identity.
    #[command(flatten)]
    pub apply: HubReviewedApplyArgs,
    /// Optional operation watch behavior.
    #[command(flatten)]
    pub operation: HubOperationArgs,
}

/// Arguments shared by every retained-control planning command.
#[derive(Args, Debug, Clone)]
pub struct HubReviewedPlanArgs {
    /// Hub connection and authentication.
    #[command(flatten)]
    pub access: HubAccessArgs,
    /// Stable key reused for every retry of this plan request (auto-generated when omitted).
    #[arg(long, value_name = "KEY")]
    pub idempotency_key: Option<String>,
}

impl HubReviewedPlanArgs {
    /// Returns the explicit `--idempotency-key` or generates a fresh random key.
    #[must_use]
    pub fn resolved_idempotency_key(&self) -> String {
        self.idempotency_key
            .clone()
            .unwrap_or_else(crate::commands::hub::mutation::new_idempotency_key)
    }
}

/// Explicit plan/apply flow for deployment-wide instance settings.
#[derive(Subcommand)]
pub enum HubInstanceSettingsMutationCmd {
    /// Create and print an immutable settings plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Set one setting as `KEY=VALUE`; repeat for multiple settings.
        #[arg(value_name = "KEY=VALUE")]
        assignments: Vec<String>,
        /// Clear one setting override; repeat for multiple settings.
        #[arg(long = "clear", value_name = "KEY")]
        clear: Vec<String>,
        /// Require this exact current settings revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed settings plan.
    Apply(HubReviewedApplyArgs),
}
