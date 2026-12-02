//! Arguments for `aos gc` — garbage collection across host, view, and remote stores.
//!
//! `GcCmd` splits garbage collection into explicit subcommands (`host`,
//! `generations`, `view`, `remote`) so incompatible flags cannot be silently
//! combined or ignored. The implementation lives in `commands::gc`.

use clap::Subcommand;

#[derive(Subcommand)]
pub enum GcCmd {
    /// Collect garbage on the local host Nix store
    Host {
        /// Delete generations older than this duration (e.g. "7d", "30d"; "all" deletes every old generation)
        #[arg(long, default_value = "7d")]
        older_than: String,
    },
    /// List local system Nix generations
    Generations,
    /// Expire TTL roots, score eviction candidates, or pin paths in a local server view
    View {
        /// View name on the local AOS server
        view: String,
        /// Also run nix-store --gc after removing roots
        #[arg(long)]
        collect: bool,
        /// Show what would be removed without acting
        #[arg(long)]
        dry_run: bool,
        /// Remove all roots for this view (decommission)
        #[arg(long, conflicts_with = "pin")]
        all: bool,
        /// Pin a store path permanently in this view (no TTL expiry)
        #[arg(long, conflicts_with_all = ["all", "dry_run", "collect"])]
        pin: Option<String>,
    },
    /// Trigger garbage collection on a remote AOS build server
    Remote {
        /// Remote server URL
        #[arg(long, env = "AOS_REMOTE")]
        remote: String,
        /// View on the remote server
        #[arg(long, env = "AOS_VIEW", default_value = "default")]
        view: String,
        /// Provisioning token for the remote server (AOS_BUILD_TOKEN or AOS_TOKEN env)
        #[arg(long, env = "AOS_BUILD_TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Also run nix-store --gc after removing roots
        #[arg(long)]
        collect: bool,
        /// Show what would be removed without acting
        #[arg(long)]
        dry_run: bool,
        /// Cap the view's store size by evicting low-score paths (e.g. "200GB")
        #[arg(long)]
        max_size: Option<String>,
    },
}
