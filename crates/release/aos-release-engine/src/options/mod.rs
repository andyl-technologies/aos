//! Typed Rust command and operation options for canonical AOS release execution.
//!
//! These structs and enums decouple the release orchestration engine from CLI
//! argument parsing so workflow drivers, library callers, and thin CLI adapters
//! all invoke the exact same typed operations. When the optional `clap` feature
//! is enabled, the same types derive `clap::Args`, `clap::Subcommand`, and
//! `clap::ValueEnum` directly so `aos-cli` needs no duplicate option mirrors.

use std::path::PathBuf;

mod step;
mod step_surface;
mod workflow;

pub use step::*;
pub use step_surface::*;
pub use workflow::*;

/// Explicit direct-upload custody and reachability overrides for Hub surfaces.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "clap", derive(clap::Args))]
pub struct ReleaseDirectUploadArgs {
    /// Read an explicit direct-provider origin/CIDR/public-CA policy
    #[cfg_attr(feature = "clap", arg(long, value_name = "FILE"))]
    pub direct_provider_policy: Option<PathBuf>,
    /// Resume or create this owner-private direct upload journal
    #[cfg_attr(feature = "clap", arg(long, value_name = "FILE"))]
    pub direct_upload_journal: Option<PathBuf>,
    /// Use a new direct upload run while preserving prior journals
    #[cfg_attr(feature = "clap", arg(long))]
    pub new_direct_upload_run: bool,
}

impl ReleaseDirectUploadArgs {
    /// Converts explicit direct-upload overrides into Hub client options.
    #[must_use]
    pub fn options(&self) -> aos_hub_client::DirectUploadOptions {
        aos_hub_client::DirectUploadOptions {
            journal: self.direct_upload_journal.clone(),
            provider_policy: self.direct_provider_policy.clone(),
            new_run: self.new_direct_upload_run,
            ..aos_hub_client::DirectUploadOptions::default()
        }
    }

    /// Captures the CLI-configurable fields of Hub direct-upload options.
    #[must_use]
    pub fn from_options(options: &aos_hub_client::DirectUploadOptions) -> Self {
        Self {
            direct_provider_policy: options.provider_policy.clone(),
            direct_upload_journal: options.journal.clone(),
            new_direct_upload_run: options.new_run,
        }
    }
}
