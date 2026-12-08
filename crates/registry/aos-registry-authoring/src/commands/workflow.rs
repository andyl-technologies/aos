//! Branch, channel, change-request, stage, and store-graph subcommands for `apr`.

use clap::Subcommand;

#[derive(Subcommand)]
pub enum RegistryStageCommand {
    /// List retained unpublished release candidates
    List {
        /// Registry to inspect
        #[arg(long)]
        registry: Option<String>,
    },
    /// Inspect one candidate's exact inventory and revision
    Show {
        /// Candidate identity
        id: String,
        /// Registry to inspect
        #[arg(long)]
        registry: Option<String>,
    },
    /// Discard a candidate after checking its current revision
    Discard {
        /// Candidate identity
        id: String,
        /// Exact expected candidate revision
        #[arg(long = "stage-revision")]
        revision: u64,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}

/// Branch subcommands.
#[derive(Subcommand)]
pub enum BranchCommand {
    /// List branches
    List {
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Create a new branch
    Create {
        /// Branch name
        name: String,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Switch to a branch
    Switch {
        /// Branch name
        name: String,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Delete a branch
    Delete {
        /// Branch name
        name: String,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}

/// Channel rollout subcommands.
#[derive(Subcommand)]
pub enum ChannelCommand {
    /// Initialize all channel partitions at one release
    Init {
        /// Channel name
        channel: String,
        /// Semver release tag
        semver: String,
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
    /// Advance channel partitions to a release
    Advance {
        /// Channel name
        channel: String,
        /// Semver release tag
        semver: String,
        /// Number of partitions to advance by ascending fill
        #[arg(long)]
        count: Option<usize>,
        /// Explicit comma-separated partition list, decimal or hex
        #[arg(long)]
        partitions: Option<String>,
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
    /// Show channel partition state
    Status {
        /// Channel name
        channel: String,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
}

/// Git-backed config change-request subcommands.
///
/// A hub commits web edits to committed config as *change requests* under
/// `refs/hub/changes/<id>`, signed by a non-roster draft-signing key (so they
/// never verify for consumers). These subcommands let a maintainer list, review
/// the diff of, and **promote** a change request — re-signing the same tree
/// with a roster key onto the tracked branch.
#[derive(Subcommand)]
pub enum ChangeCommand {
    /// List the registry's open change requests
    List {
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show a change request's diff vs the current branch HEAD
    Show {
        /// The change-request id (the `refs/hub/changes/<id>` suffix)
        id: String,
        /// Show only file stats
        #[arg(long)]
        stat: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Promote a change request: re-sign its tree onto the branch and push
    Merge {
        /// The change-request id to promote
        id: String,
        /// Signing key file (an SSH private key) to re-sign with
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

/// `store/` realisation-graph subcommands.
#[derive(Subcommand)]
pub enum StoreCommand {
    /// Bless a store path's local content (whole closure) into the graph
    Bless {
        /// Nix store path whose closure to record
        store_path: String,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Custom commit message
        #[arg(long)]
        message: Option<String>,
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
    /// Revoke a blessed realisation (stops the bytes verifying on next sync)
    Revoke {
        /// Store path or bare store-path hash to revoke
        store_path: String,
        /// Specific CA realisation to revoke (all realisations if omitted)
        #[arg(long)]
        realisation: Option<String>,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Custom commit message
        #[arg(long)]
        message: Option<String>,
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
    /// Check graph health and closure coverage
    Verify {
        /// Also recompute local store NAR hashes and require blessed matches
        #[arg(long)]
        deep: bool,
        /// Registry to operate on
        #[arg(long)]
        registry: Option<String>,
    },
    /// Record every published closure from the local Nix store in one pass
    Backfill {
        /// Bless additional content for paths already recorded with different
        /// bits instead of failing
        #[arg(long)]
        bless: bool,
        /// Skip creating a git commit
        #[arg(long)]
        no_commit: bool,
        /// Custom commit message
        #[arg(long)]
        message: Option<String>,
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
}
