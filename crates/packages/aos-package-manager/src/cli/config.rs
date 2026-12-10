//! Runtime configuration worktree and credential subcommands for `apm`.

use std::path::PathBuf;

use clap::Subcommand;

#[derive(Subcommand)]
pub enum RuntimeConfigCommand {
    /// Restore a previous configuration generation
    Rollback {
        #[arg(long)]
        generation: Option<u32>,
        /// List configuration generations
        #[arg(long)]
        list: bool,
    },
    /// Show the active immutable set and mutable worktree state.
    Status {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// List discoverable worktree module entrypoints.
    List {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Add a new module to the worktree.
    Add {
        source: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Atomically replace an existing worktree module.
    Replace {
        name: String,
        source: PathBuf,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Move a worktree module to the recoverable sibling trash directory.
    Remove {
        name: String,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
    /// Evaluate and optionally activate the complete worktree transaction.
    Apply {
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
        #[arg(long = "eval-root", default_value = "/var/lib/aos/evaluation")]
        eval_root: PathBuf,
        #[arg(long = "allow-unprivileged-worktree", hide = true)]
        allow_unprivileged_worktree: bool,
    },
    /// Preview the complete worktree transaction without activation.
    Diff {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
        #[arg(long = "eval-root", default_value = "/var/lib/aos/evaluation")]
        eval_root: PathBuf,
        #[arg(long = "allow-unprivileged-worktree", hide = true)]
        allow_unprivileged_worktree: bool,
    },
    /// Restore the worktree from the active immutable set.
    Discard {
        #[arg(long, default_value = "/var/lib/aos/config/modules.d")]
        worktree: PathBuf,
    },
}

/// Package credential helper operations.
#[derive(Subcommand)]
pub enum CredentialCommand {
    /// Encrypt plaintext for a typed configuration credential declaration.
    Encrypt {
        /// systemd credential name
        name: String,
        /// Plaintext credential file
        input: PathBuf,
        /// Write encrypted payload to this file
        #[arg(long)]
        output: Option<PathBuf>,
        /// Signed PCR public key
        #[arg(long = "pcr-public-key")]
        pcr_public_key: Option<PathBuf>,
    },
}
