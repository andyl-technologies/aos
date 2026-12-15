//! Complete end-to-end execution engine for all 29 Terrane CLI commands
//! against `FsStore` (`file://`), `S3Store` (`s3://` and `gs://`), and
//! `HttpGatewayClient` (`https://` / `http://`).
//!
//! # Submodule map
//!
//! - `keys`: Ed25519 signing seed and token holder key loading
//!   (`read_holder_key`, `read_key_seed`) with explicit prefix disambiguation.
//! - `store`: store handle abstraction, authentication credentials, unified
//!   L0 WAL + L1 multimap catalog access, and object/tree/commit/history
//!   helpers.
//! - `mount`: Linux overlayfs / FUSE / composefs mount state management,
//!   `/proc/self/mountinfo` parsing, and `mount`/`unmount` commands.
//! - `repo_cmds`: repository initialization, status, checkout, ref mutation,
//!   promotion, provenance endorsement/recall, and DR restore commands
//!   (`init`, `status`, `commit`, `checkout`, `fork`, `merge`, `fold`, `tag`,
//!   `delete`, `promote`, `endorse`, `recall *`, `restore`).
//! - `history_cmds`: read-only history and tree inspection commands (`diff`,
//!   `log`, `blame`).
//! - `ops_cmds`: replication, token lifecycle, L0->L1 compaction, unified
//!   catalog garbage collection, and sharded job commands (`push`, `pull`,
//!   `token *`, `compact`, `gc`, `job *`).

mod history_cmds;
mod keys;
mod mount;
mod ops_cmds;
mod repo_cmds;
mod store;

pub use store::{DEFAULT_LOADER_CACHE_BYTES, DirectObjectLoader, StreamingPackBatcher};
use terrane_catalog::{FreshnessMode, Selector, Tier};
use terrane_core::refs::RefName;
use terrane_format::domain::Domain;
pub use terrane_jobs::pack_cache::GatewayPackCache;
use terrane_jobs::pack_cache::{PackCacheError, PackCacheErrorKind};

pub use self::mount::{writable_mount_state_dir, writable_mount_state_path};
use crate::parser::{
    Failure, Invocation, parse_domain, parse_freshness, parse_ref, parse_selector_spec,
    parse_store_url,
};

/// Maximum directory depth loaded from a Prolly tree.
pub(super) const MAX_TREE_DEPTH: usize = 256;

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

/// Builds the effective provenance [`Selector`] from global `--selector` and
/// `--freshness` flags, if either was provided.
pub(super) fn selected_selector(inv: &Invocation) -> Result<Option<Selector>, CliError> {
    let base_sel =
        match inv.flag_value("selector") {
            Some(raw) => Some(parse_selector_spec(raw).ok_or_else(|| {
                CliError::new(Failure::Usage, format!("invalid --selector: {raw}"))
            })?),
            None => None,
        };
    let freshness_override =
        match inv.flag_value("freshness") {
            Some(raw) => Some(parse_freshness(raw).ok_or_else(|| {
                CliError::new(Failure::Usage, format!("invalid --freshness: {raw}"))
            })?),
            None => None,
        };

    match (base_sel, freshness_override) {
        (None, None) => Ok(None),
        (Some(mut sel), Some(fm)) => {
            sel.freshness = fm;
            Ok(Some(sel))
        }
        (Some(sel), None) => Ok(Some(sel)),
        (None, Some(fm)) => Ok(Some(Selector {
            tiers: vec![Tier {
                name: b"default".to_vec(),
                required_labels: Vec::new(),
                priority: 0,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            }],
            required_local: Vec::new(),
            freshness: fm,
            local_floor_seq: 0,
        })),
    }
}

/// Returns a permissive default selector (`tier:0:*`, `FreshnessMode::Monotonic`)
/// used when no `--selector` flag was provided on direct-store reads.
pub(super) fn default_permissive_selector() -> Selector {
    Selector {
        tiers: vec![Tier {
            name: b"default".to_vec(),
            required_labels: Vec::new(),
            priority: 0,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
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
        ["promote"] => repo_cmds::cmd_promote(inv, pack_cache).await,
        ["endorse"] => repo_cmds::cmd_endorse(inv, pack_cache).await,
        ["recall", "content"] => repo_cmds::cmd_recall_content(inv, pack_cache).await,
        ["recall", "payload"] => repo_cmds::cmd_recall_payload(inv, pack_cache).await,
        ["recall", "token"] => repo_cmds::cmd_recall_token(inv, pack_cache).await,
        ["restore"] => repo_cmds::cmd_restore(inv, pack_cache).await,
        ["mount"] => mount::cmd_mount(inv, pack_cache).await,
        ["unmount"] => mount::cmd_unmount(inv),
        ["push"] => ops_cmds::cmd_push(inv, pack_cache).await,
        ["pull"] => ops_cmds::cmd_pull(inv, pack_cache).await,
        ["token", "issue"] => ops_cmds::cmd_token_issue(inv),
        ["token", "attenuate"] => ops_cmds::cmd_token_attenuate(inv),
        ["token", "show"] => ops_cmds::cmd_token_show(inv),
        ["compact"] => ops_cmds::cmd_compact(inv, pack_cache).await,
        ["gc"] => ops_cmds::cmd_gc(inv, pack_cache).await,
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
