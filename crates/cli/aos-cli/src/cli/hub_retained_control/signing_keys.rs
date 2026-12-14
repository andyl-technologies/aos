//! Retained-control command definitions for Hub signing keys and signing usages.

use clap::Subcommand;
use std::num::NonZeroU64;
use std::path::PathBuf;

use super::super::{HubAccessArgs, HubPaginationArgs};
use super::{HubReviewedApplyArgs, HubReviewedPlanArgs};

/// Signing-key inventory and reviewed lifecycle commands.
#[derive(Subcommand)]
pub enum HubSigningKeyCmd {
    /// List signing keys at one exact owner scope.
    List {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Canonical organization, registry, or cache scope key.
        #[arg(long)]
        scope: String,
        /// Result pagination.
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one signing key and its active generation.
    Show {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Canonical organization, registry, or cache scope key.
        #[arg(long)]
        scope: String,
        /// Stable signing-key name within the owner scope.
        name: String,
    },
    /// Enroll a signing key through immutable review.
    Enroll {
        #[command(subcommand)]
        command: HubSigningKeyEnrollCmd,
    },
    /// Rotate a signing key through immutable review.
    Rotate {
        #[command(subcommand)]
        command: HubSigningKeyRotateCmd,
    },
    /// Retire a signing key through immutable review.
    Retire {
        #[command(subcommand)]
        command: HubSigningKeyRetireCmd,
    },
    /// Inspect, attach, or detach one typed signing usage.
    Usage {
        #[command(subcommand)]
        command: HubSigningKeyUsageCmd,
    },
}

/// Explicit plan/apply flow for signing-key enrollment.
#[derive(Subcommand)]
pub enum HubSigningKeyEnrollCmd {
    /// Create and print an immutable signing-key enrollment plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Canonical organization, registry, or cache scope key.
        #[arg(long)]
        scope: String,
        /// Stable signing-key name within the owner scope.
        name: String,
        /// File containing the canonical public key.
        #[arg(long, value_name = "FILE")]
        public_key_file: PathBuf,
        /// SHA-256 fingerprint of the canonical public-key bytes.
        #[arg(long, value_name = "SHA256")]
        public_key_fingerprint: String,
        /// Select external custody (the only supported mode).
        #[arg(long, value_parser = ["external"])]
        custody: String,
    },
    /// Apply an exact previously reviewed enrollment plan.
    Apply(HubReviewedApplyArgs),
}

/// Explicit plan/apply flow for signing-key rotation.
#[derive(Subcommand)]
pub enum HubSigningKeyRotateCmd {
    /// Create and print an immutable signing-key rotation plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Canonical organization, registry, or cache scope key.
        #[arg(long)]
        scope: String,
        /// Stable signing-key name within the owner scope.
        name: String,
        /// File containing the successor canonical public key.
        #[arg(long, value_name = "FILE")]
        public_key_file: PathBuf,
        /// SHA-256 fingerprint of the canonical public-key bytes.
        #[arg(long, value_name = "SHA256")]
        public_key_fingerprint: String,
        /// Select external custody (the only supported mode).
        #[arg(long, value_parser = ["external"])]
        custody: String,
        /// Require this exact current signing-key revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed rotation plan.
    Apply(HubReviewedApplyArgs),
}

/// Explicit plan/apply flow for signing-key retirement.
#[derive(Subcommand)]
pub enum HubSigningKeyRetireCmd {
    /// Create and print an immutable signing-key retirement plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Canonical organization, registry, or cache scope key.
        #[arg(long)]
        scope: String,
        /// Stable signing-key name within the owner scope.
        name: String,
        /// Require this exact current signing-key revision.
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed retirement plan.
    Apply(HubReviewedApplyArgs),
}

/// Inspection and explicit plan/apply flow for one signing-key usage.
#[derive(Subcommand)]
pub enum HubSigningKeyUsageCmd {
    /// Show one typed consumer usage and its exact pinned generation.
    Show {
        /// Hub connection and authentication.
        #[command(flatten)]
        access: HubAccessArgs,
        /// Stable typed consumer identity.
        #[arg(long)]
        consumer: String,
        /// Typed signing purpose.
        #[arg(long, value_parser = ["registry-publication", "nar-info", "channel-frontier"])]
        purpose: String,
    },
    /// Create and print an immutable signing-usage plan.
    Plan {
        /// Plan request identity and Hub access.
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        /// Stable typed consumer identity.
        #[arg(long)]
        consumer: String,
        /// Typed signing purpose.
        #[arg(long, value_parser = ["registry-publication", "nar-info", "channel-frontier"])]
        purpose: String,
        /// Stable signing-key identity.
        #[arg(long)]
        signing_key: String,
        /// Exact immutable signing-key generation.
        #[arg(long)]
        generation: NonZeroU64,
        /// Attach or detach the usage.
        #[arg(long, value_parser = ["active", "detached"])]
        state: String,
        /// Require this usage revision (`absent` for a new association).
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed usage plan.
    Apply(HubReviewedApplyArgs),
}
