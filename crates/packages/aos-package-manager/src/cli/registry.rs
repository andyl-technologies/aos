//! Consumer registry configuration subcommands for `apm registry`.

use clap::Subcommand;

pub use aos_registry_client::cli_presentation::TrustCommand;

/// Consumer registry configuration commands exposed by `apm registry`.
#[derive(Subcommand)]
pub enum ApmRegistryCommand {
    /// List configured registries and priorities
    List,
    /// Add a registry and optionally synchronize it immediately
    Add {
        /// Registry URL
        url: String,
        /// Registry name (derived from URL if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Priority (higher = preferred)
        #[arg(long, default_value = "500")]
        priority: u32,
        /// Pin to exact commit hash
        #[arg(long, group = "tracking")]
        commit: Option<String>,
        /// Track a branch HEAD
        #[arg(long, group = "tracking")]
        branch: Option<String>,
        /// Track a signed rollout channel
        #[arg(long, group = "tracking")]
        channel: Option<String>,
        /// Pin to exact tag name
        #[arg(long, group = "tracking")]
        tag: Option<String>,
        /// Select tags with a semantic-version constraint
        #[arg(long, group = "tracking")]
        version: Option<String>,
        /// Pin an exact trusted registry signing key; repeat for rotations
        #[arg(long = "trust-key", conflicts_with = "no_verify")]
        trust_key: Vec<String>,
        /// Disable signature verification for local development
        #[arg(long = "no-verify")]
        no_verify: bool,
        /// Write configuration without cloning the registry
        #[arg(long = "no-clone")]
        no_clone: bool,
    },
    /// Remove a configured registry
    Remove {
        /// Registry name
        name: String,
        /// Keep the local checkout
        #[arg(long)]
        keep_local: bool,
        /// Remove a checkout with unpublished or uncommitted authoring work
        #[arg(long)]
        force: bool,
    },
    /// Enable a configured registry
    Enable {
        /// Registry name
        name: String,
    },
    /// Disable a configured registry without deleting it
    Disable {
        /// Registry name
        name: String,
    },
    /// Manage trusted consumer keys
    Trust {
        /// Trust-store operation
        #[command(subcommand)]
        command: TrustCommand,
    },
}
