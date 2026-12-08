//! Registry authoring command arguments and dispatch vocabulary.

mod distribution;
mod release;
mod trust;
mod workflow;

use std::path::PathBuf;

use clap::Subcommand;

pub use distribution::{
    CacheCommand, CacheGenerateArgs, CacheUploadAuthArgs, OriginCommand, UploadConfigField,
    WebCommand,
};
pub use release::{RegistryPublishArgs, RegistryReleaseArgs};
pub use trust::{KeysCommand, TrustCommand};
pub use workflow::{
    BranchCommand, ChangeCommand, ChannelCommand, RegistryStageCommand, StoreCommand,
};

/// Registry workspace and authoring commands exposed by `apr`.
#[derive(Subcommand)]
pub enum RegistryCommand {
    // ----- Registry Lifecycle -----
    /// Initialize a new empty registry
    Create {
        /// Registry name
        name: String,
        /// Remote URL to set as origin
        #[arg(long)]
        remote: Option<String>,
        /// Public trust key to write into committed keys.toml
        /// (`<registry>:Ed25519:<base64>`)
        #[arg(long = "trust-key")]
        trust_key: Option<String>,
        /// Identifier for --trust-key inside keys.toml
        #[arg(long = "trust-key-id")]
        trust_key_id: Option<String>,
        /// Add another active key to the initial keys.toml (repeatable; requires --trust-key)
        #[arg(long = "roster-key", value_name = "ID=TRUST_LINE")]
        roster_key: Vec<String>,
        /// Private key path used to sign the initial commit
        /// (required with --trust-key)
        #[arg(long)]
        key: Option<String>,
        /// Key id whose configured private key signs the initial commit
        #[arg(long = "key-id")]
        key_id: Option<String>,
    },
    /// List configured registries and priorities
    List,
    /// Add a registry (clone remote into storage)
    Add {
        /// Registry URL
        url: String,
        /// Registry name (derived from URL if omitted)
        #[arg(long)]
        name: Option<String>,
        /// Priority (higher = preferred)
        #[arg(long, default_value = "500")]
        priority: u32,
        /// Pin to exact commit hash (mutually exclusive with other tracking flags)
        #[arg(long, group = "tracking")]
        commit: Option<String>,
        /// Track a branch HEAD (mutually exclusive with other tracking flags)
        #[arg(long, group = "tracking")]
        branch: Option<String>,
        /// Track a signed rollout channel (mutually exclusive with other tracking flags)
        #[arg(long, group = "tracking")]
        channel: Option<String>,
        /// Pin to exact tag name (mutually exclusive with other tracking flags)
        #[arg(long, group = "tracking")]
        tag: Option<String>,
        /// Semver version constraint on tags (mutually exclusive with other tracking flags)
        #[arg(long, group = "tracking")]
        version: Option<String>,
        /// Trusted registry signing key in `<registry>:Ed25519:<base64>` form; repeat to pin multiple rotation anchors
        #[arg(long = "trust-key", conflicts_with = "no_verify")]
        trust_key: Vec<String>,
        /// Disable signature verification for this registry (writes
        /// `[registry.signing] required = false`; unverified syncs are
        /// intended for local development registries only)
        #[arg(long = "no-verify")]
        no_verify: bool,
        /// Register the config only; skip cloning the registry into local storage
        #[arg(long = "no-clone")]
        no_clone: bool,
    },
    /// Remove a registry
    Remove {
        /// Registry name
        name: String,
        /// Keep local clone on disk
        #[arg(long)]
        keep_local: bool,
        /// Delete the local clone even when it is an authoring clone with
        /// uncommitted or unpushed work
        #[arg(long)]
        force: bool,
    },
    /// Enable a configured registry
    Enable {
        /// Registry name
        name: String,
    },
    /// Disable a configured registry without removing its config or cache
    Disable {
        /// Registry name
        name: String,
    },
    /// Manage trusted registry signing keys
    Trust {
        /// The trust-store operation to run
        #[command(subcommand)]
        command: TrustCommand,
    },
    /// Manage the committed registry keys.toml roster
    Keys {
        /// The keys.toml roster operation to run
        #[command(subcommand)]
        command: KeysCommand,
    },
    // ----- Package Entries -----
    /// Publish a package to the registry from a store path
    Publish(Box<RegistryPublishArgs>),
    /// Remove a package entry from the registry
    Unpublish {
        /// Package name
        package: String,
        /// Specific version to remove (removes all if omitted)
        version: Option<String>,
        /// Platform to remove
        #[arg(long)]
        platform: Option<String>,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Custom commit message
        #[arg(long)]
        message: Option<String>,
        /// Private key path used to sign the unpublish commit
        #[arg(long)]
        key: Option<String>,
        /// Active key id whose configured private key signs the unpublish commit
        #[arg(long = "key-id")]
        key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },

    // ----- Registry Query -----
    /// Show a package entry from the registry
    Show {
        /// Package name
        package: String,
        /// Specific version
        #[arg(long)]
        version: Option<String>,
        /// Show raw TOML
        #[arg(long)]
        raw: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// List packages in the registry
    Packages {
        /// Filter by platform
        #[arg(long)]
        platform: Option<String>,
        /// Show only packages with newer versions available
        #[arg(long)]
        outdated: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Validate TOML schema and hashes
    Verify {
        /// Verify only this package
        #[arg(long)]
        package: Option<String>,
        /// Attempt to fix validation errors
        #[arg(long)]
        fix: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show pending changes vs HEAD or remote
    Diff {
        /// Show only file stats
        #[arg(long)]
        stat: bool,
        /// Diff against remote
        #[arg(long)]
        remote: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Validate cache has all referenced store paths
    Validate {
        /// Validate only this package
        #[arg(long)]
        package: Option<String>,
        /// Filter by platform
        #[arg(long)]
        platform: Option<String>,
        /// Remove entries whose paths are missing
        #[arg(long)]
        fix: bool,
        /// Number of parallel HEAD requests
        #[arg(short, long, default_value = "32")]
        jobs: u32,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },

    // ----- Git Workflow -----
    /// Show working tree status
    Status {
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Commit explicit registry paths through AOS's in-process signer
    Commit {
        /// Registry-relative paths to stage and commit
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Commit message
        #[arg(short, long)]
        message: String,
        /// Private key path used to sign the commit
        #[arg(long)]
        key: Option<String>,
        /// Active key id whose configured private key signs the commit
        #[arg(long = "key-id")]
        key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show commit history
    Log {
        /// Filter log by package
        #[arg(long)]
        package: Option<String>,
        /// Number of commits to show
        #[arg(short, default_value = "20")]
        n: u32,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Branch operations
    Branch {
        /// The branch operation to run
        #[command(subcommand)]
        command: BranchCommand,
    },
    /// Push to remote
    Push {
        /// Branch to push
        #[arg(long)]
        branch: Option<String>,
        /// Set upstream tracking
        #[arg(long)]
        set_upstream: bool,
        /// Force push
        #[arg(long)]
        force: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Fetch and fast-forward from remote
    Pull {
        /// Use rebase instead of merge
        #[arg(long)]
        rebase: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Merge a branch
    Merge {
        /// Branch to merge
        branch: String,
        /// Create a merge commit even for fast-forward
        #[arg(long)]
        no_ff: bool,
        /// Squash commits
        #[arg(long)]
        squash: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Channel rollout operations
    Channel {
        /// The channel operation to run
        #[command(subcommand)]
        command: ChannelCommand,
    },
    /// Git-backed config change requests (hub `refs/hub/changes/*`)
    Change {
        /// The change-request operation to run
        #[command(subcommand)]
        command: ChangeCommand,
    },
    /// Static Nix-cache operations
    #[command(
        after_help = "Related commands:\n  aos cache      Push or pull Nix store closures to/from a binary cache URL\n  aos hub cache  Inspect or administer Hub-hosted cache entries and origins"
    )]
    Cache {
        /// The cache operation to run
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Maintain the store/ realisation graph (blessed bytes + content addresses)
    Store {
        /// The realisation-graph operation to run
        #[command(subcommand)]
        command: StoreCommand,
    },
    /// Static git-origin upload operations
    Origin {
        /// The origin operation to run
        #[command(subcommand)]
        command: OriginCommand,
    },
    /// Static web-surface operations (the on-CDN no-JS browse pages)
    Web {
        /// The web operation to run
        #[command(subcommand)]
        command: WebCommand,
    },
    /// Inspect or discard isolated unpublished release candidates
    Stage {
        #[command(subcommand)]
        command: RegistryStageCommand,
    },
    /// Run the ordered producer release pipeline
    Release(Box<RegistryReleaseArgs>),

    // ----- Release -----
    /// Create a git tag
    Tag {
        /// Tag name
        name: String,
        /// Tag message
        #[arg(long)]
        message: Option<String>,
        /// Signing key
        #[arg(long)]
        key: Option<String>,
        /// Resolve signing key path from [registry.signing_keys] by keys.toml id
        #[arg(long = "key-id")]
        key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Re-sign an existing release tag
    Sign {
        /// Tag name to re-sign
        tag: Option<String>,
        /// Signing key
        #[arg(long)]
        key: Option<String>,
        /// Resolve signing key path from [registry.signing_keys] by keys.toml id
        #[arg(long = "key-id")]
        key_id: Option<String>,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}
