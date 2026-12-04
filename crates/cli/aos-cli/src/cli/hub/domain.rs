//! Arguments for `aos hub domain` subcommands.

use clap::{Args, Subcommand};

use super::{HubAccessArgs, HubPaginationArgs, ReviewedCmd, ReviewedOpCmd};
use crate::cli::HubReviewedPlanArgs;

#[derive(Subcommand)]
pub enum HubDomainCmd {
    /// List domains visible at an optional organization scope
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        /// Limit results to one organization
        #[arg(long)]
        org: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show desired and observed domain state
    #[command(alias = "status")]
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        hostname: String,
    },
    /// Add an immutable DNS hostname through immutable review
    Add {
        #[command(subcommand)]
        command: HubDomainAddCmd,
    },
    /// Configure domain DNS ownership and records
    Dns {
        #[command(subcommand)]
        command: HubDomainDnsCmd,
    },
    /// Configure domain certificate issuance
    Certificate {
        #[command(subcommand)]
        command: HubDomainCertificateCmd,
    },
    /// Verify DNS-name ownership through immutable review
    Verify {
        #[command(subcommand)]
        command: HubDomainVerifyCmd,
    },
    /// Remove an unused domain through immutable review
    Remove {
        #[command(subcommand)]
        command: HubDomainRemoveCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubDomainAddPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub hostname: String,
    #[arg(long)]
    pub org: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubDomainAddCmd = ReviewedCmd<HubDomainAddPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubDomainVerifyPlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    /// Select the domain by DNS hostname or stable identity
    #[arg(value_name = "HOSTNAME_OR_ID")]
    pub hostname: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubDomainVerifyCmd = ReviewedOpCmd<HubDomainVerifyPlanArgs>;

#[derive(Args, Debug, Clone)]
pub struct HubDomainRemovePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub hostname: String,
    #[arg(long, value_name = "VERSION")]
    pub if_version: String,
}

pub type HubDomainRemoveCmd = ReviewedCmd<HubDomainRemovePlanArgs>;

#[derive(Subcommand)]
pub enum HubDomainDnsCmd {
    /// Configure Hub-managed or external DNS through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDomainDnsConfigureCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubDomainDnsConfigurePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub hostname: String,
    #[arg(long, value_parser = ["hub-managed", "external"])]
    pub mode: String,
    #[arg(long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub zone_id: Option<String>,
    #[arg(long)]
    pub record_ttl: Option<u32>,
    #[arg(long)]
    pub expected_target: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubDomainDnsConfigureCmd = ReviewedCmd<HubDomainDnsConfigurePlanArgs>;

#[derive(Subcommand)]
pub enum HubDomainCertificateCmd {
    /// Configure Hub-managed or external certificate issuance through immutable review
    Configure {
        #[command(subcommand)]
        command: HubDomainCertificateConfigureCmd,
    },
}

#[derive(Args, Debug, Clone)]
pub struct HubDomainCertificateConfigurePlanArgs {
    #[command(flatten)]
    pub request: HubReviewedPlanArgs,
    pub hostname: String,
    #[arg(long, value_parser = ["hub-managed", "external"])]
    pub mode: String,
    #[arg(long)]
    pub certificate_ref: Option<String>,
    #[arg(long, value_name = "VERSION")]
    pub if_version: Option<String>,
}

pub type HubDomainCertificateConfigureCmd = ReviewedCmd<HubDomainCertificateConfigurePlanArgs>;
