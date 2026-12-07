//! Arguments for `aos hub` package, channel, and publication subcommands.

use clap::Subcommand;
use std::path::PathBuf;

use super::{HubAccessArgs, HubPaginationArgs};

#[derive(Subcommand)]
pub enum HubPackageCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        name: String,
    },
}

#[derive(Subcommand)]
pub enum HubChannelCmd {
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        name: String,
    },
}

#[derive(Subcommand)]
pub enum HubPublishCmd {
    /// List publication sessions newest first
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        /// Filter by an exact publication lifecycle state
        #[arg(long, value_parser = ["preparing", "writing_pointers", "ready", "failed", "retired"])]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Atomically publish a complete APR surface to every required placement
    Upload {
        #[command(flatten)]
        access: HubAccessArgs,
        #[command(flatten)]
        direct_upload: crate::cli::DirectUploadArgs,
        registry: String,
        /// Read a reviewed publication manifest instead of deriving one from --root.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Read every declared object below this surface root.
        #[arg(long)]
        root: PathBuf,
    },
    Begin {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        /// Read the exact publication manifest from this JSON file.
        #[arg(long)]
        manifest: PathBuf,
    },
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
    Commit {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
    Abort {
        #[command(flatten)]
        access: HubAccessArgs,
        publication_id: String,
    },
}
