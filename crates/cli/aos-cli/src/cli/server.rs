//! Arguments for `aos token` — server-side provisioning-token management.
//!
//! `TokenArgs` and `TokenCmd` define the lifecycle operations on local
//! `aos serve` provisioning tokens (`create`, `list`, `revoke`, `rotate`)
//! over the daemon's trusted bootstrap Unix socket. For Hub API personal
//! access tokens, use `aos hub access-token`.
//!
//! Doc comments here are clap `--help` text; the implementation lives in
//! `commands::token`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Args)]
pub struct TokenArgs {
    /// Path to the aos-serve bootstrap Unix socket (overrides --config)
    #[arg(long, env = "AOS_BOOTSTRAP_SOCKET", global = true)]
    pub socket: Option<PathBuf>,
    /// Path to serve.toml to read [bootstrap].socket from
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: TokenCmd,
}

#[derive(Subcommand)]
pub enum TokenCmd {
    /// Create a new provisioning token
    Create {
        /// Views this token can access (repeatable)
        #[arg(short = 'V', long, required = true)]
        view: Vec<String>,
        /// Comma-separated permissions (e.g., "read,build")
        #[arg(short, long, default_value = "read")]
        permissions: String,
        /// Token expiry duration (e.g., "90d", "24h")
        #[arg(short, long)]
        expires: Option<String>,
        /// Optional comment / description
        #[arg(long)]
        comment: Option<String>,
    },
    /// List active provisioning tokens
    List,
    /// Revoke a provisioning token
    Revoke {
        /// Token ID to revoke
        #[arg(long)]
        token_id: String,
    },
    /// Rotate a provisioning token (revoke old + create new)
    Rotate {
        /// Token ID to rotate
        #[arg(long)]
        token_id: String,
    },
}
