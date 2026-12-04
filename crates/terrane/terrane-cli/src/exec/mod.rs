//! Complete end-to-end execution engine for all 25 Terrane CLI commands
//! against `FsStore` (`file://`), `S3Store` (`s3://` and `gs://`), and
//! `HttpGatewayClient` (`https://` / `http://`).
//!
//! # Submodule map
//!
//! - `keys`: Ed25519 signing seed and token holder key loading
//!   (`read_holder_key`, `read_key_seed`) with explicit prefix disambiguation.
//! - `store`: store handle abstraction, authentication credentials, and
//!   object/tree/commit/history helpers.
//! - `mount`: Linux overlayfs / FUSE / composefs mount state management,
//!   `/proc/self/mountinfo` parsing, and `mount`/`unmount` commands.
//! - `repo_cmds`: repository initialization, status, checkout, and mutation
//!   commands (`init`, `status`, `commit`, `checkout`, `fork`, `merge`, `fold`,
//!   `tag`, `delete`, `fence`, `restore`).
//! - `history_cmds`: read-only history and tree inspection commands (`diff`,
//!   `log`, `blame`).
//! - `ops_cmds`: replication, token lifecycle, garbage collection, cache
//!   retention, and sharded job commands (`push`, `pull`, `token *`, `gc`,
//!   `retain`, `job *`).

mod history_cmds;
mod keys;
mod mount;
mod ops_cmds;
mod repo_cmds;
mod store;

use terrane_core::refs::RefName;
use terrane_format::domain::Domain;
pub use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::pack_cache::{PackCacheError, PackCacheErrorKind};

pub use self::mount::{writable_mount_state_dir, writable_mount_state_path};
use crate::parser::{Failure, Invocation, parse_domain, parse_ref, parse_store_url};

/// Maximum directory depth loaded from a Prolly tree.
pub(super) const MAX_TREE_DEPTH: usize = 256;

/// Default retention age in seconds when `--age` is omitted on `terrane retain` (`7` days).
pub(super) const DEFAULT_RETAIN_AGE: u64 = 7 * 24 * 3600;

/// Structured CLI execution failure pairing a [`Failure`] exit code with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Specification exit-status category (`2..=7`).
    pub failure: Failure,
    /// Human-readable error diagnostic.
    pub message: String,
}

impl CliError {
    /// Constructs a new [`CliError`].
    #[must_use]
    pub fn new(failure: Failure, message: impl Into<String>) -> Self {
        Self {
            failure,
            message: message.into(),
        }
    }
}

impl From<PackCacheError> for CliError {
    fn from(err: PackCacheError) -> Self {
        let failure = match err.kind {
            PackCacheErrorKind::Corrupt => Failure::Corrupt,
            PackCacheErrorKind::Unavailable => Failure::Unavailable,
        };
        Self::new(failure, err.message)
    }
}

pub(super) fn require_store_raw(inv: &Invocation) -> Result<&str, CliError> {
    let raw = inv
        .flag_value("store")
        .ok_or_else(|| CliError::new(Failure::Usage, "missing required flag --store"))?;
    if parse_store_url(raw).is_none() && !raw.starts_with("http://") {
        return Err(CliError::new(
            Failure::Usage,
            format!("invalid store URL: {raw}"),
        ));
    }
    Ok(raw)
}

pub(super) fn selected_domain(inv: &Invocation) -> Result<Domain, CliError> {
    match inv.flag_value("domain") {
        None => Ok(Domain::Public),
        Some(raw) => parse_domain(raw)
            .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid domain: {raw}"))),
    }
}

pub(super) fn selected_ref(inv: &Invocation) -> Result<RefName, CliError> {
    let raw = inv.flag_value("ref").unwrap_or("heads/main");
    parse_ref(raw).ok_or_else(|| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))
}

pub(super) fn render_path_bytes(path: &[Vec<u8>]) -> String {
    path.iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Dispatches and executes any parsed Terrane CLI [`Invocation`] using an
/// explicit [`GatewayPackCache`], returning the rendered stdout output text.
///
/// # Errors
///
/// Returns [`CliError`] with the canonical [`Failure`] exit code on failure.
pub async fn execute_with_pack_cache(
    inv: &Invocation,
    pack_cache: &GatewayPackCache,
) -> Result<String, CliError> {
    match inv.command.words {
        ["init"] => repo_cmds::cmd_init(inv, pack_cache).await,
        ["status"] => repo_cmds::cmd_status(inv, pack_cache).await,
        ["commit"] => repo_cmds::cmd_commit(inv, pack_cache).await,
        ["checkout"] => repo_cmds::cmd_checkout(inv, pack_cache).await,
        ["fork"] => repo_cmds::cmd_fork(inv, pack_cache).await,
        ["merge"] => repo_cmds::cmd_merge(inv, pack_cache).await,
        ["fold"] => repo_cmds::cmd_fold(inv, pack_cache).await,
        ["diff"] => history_cmds::cmd_diff(inv, pack_cache).await,
        ["log"] => history_cmds::cmd_log(inv, pack_cache).await,
        ["blame"] => history_cmds::cmd_blame(inv, pack_cache).await,
        ["tag"] => repo_cmds::cmd_tag(inv, pack_cache).await,
        ["delete"] => repo_cmds::cmd_delete(inv, pack_cache).await,
        ["fence"] => repo_cmds::cmd_fence(inv, pack_cache).await,
        ["restore"] => repo_cmds::cmd_restore(inv, pack_cache).await,
        ["mount"] => mount::cmd_mount(inv, pack_cache).await,
        ["unmount"] => mount::cmd_unmount(inv),
        ["push"] => ops_cmds::cmd_push(inv, pack_cache).await,
        ["pull"] => ops_cmds::cmd_pull(inv, pack_cache).await,
        ["token", "issue"] => ops_cmds::cmd_token_issue(inv),
        ["token", "attenuate"] => ops_cmds::cmd_token_attenuate(inv),
        ["token", "show"] => ops_cmds::cmd_token_show(inv),
        ["gc"] => ops_cmds::cmd_gc(inv, pack_cache).await,
        ["retain"] => ops_cmds::cmd_retain(inv, pack_cache).await,
        ["job", "run"] => ops_cmds::cmd_job_run(inv, pack_cache).await,
        ["job", "status"] => ops_cmds::cmd_job_status(inv).await,
        other => Err(CliError::new(
            Failure::Usage,
            format!("unhandled command `{}`", other.join(" ")),
        )),
    }
}

/// Dispatches and executes any parsed Terrane CLI [`Invocation`], returning
/// the rendered stdout output text.
///
/// # Errors
///
/// Returns [`CliError`] with the canonical [`Failure`] exit code on failure.
pub async fn execute(inv: &Invocation) -> Result<String, CliError> {
    let pack_cache = GatewayPackCache::from_env();
    execute_with_pack_cache(inv, &pack_cache).await
}
