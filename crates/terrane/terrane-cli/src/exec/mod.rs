//! Complete end-to-end execution engine for all 29 Terrane CLI commands
//! against `file://`, `s3://`, `gs://`, and `https://` / `http://` stores.
//!
//! # Submodule map
//!
//! - `client`: `terrane-sdk` client builder, credential loading, error mapping,
//!   and parser-to-SDK conversions powering all normal user commands.
//! - `admin`: isolated direct object-store opener for privileged administrative
//!   commands (`init`, `restore`, `gc`, and `compact`).
//! - `keys`: Ed25519 signing seed and token holder key loading
//!   (`read_signing_key`, `read_holder_key`, `read_key_seed`).
//! - `mount`: Linux overlayfs / FUSE / composefs mount state management and
//!   `mount`/`unmount` commands.
//! - `repo_cmds`: repository initialization, status, checkout, ref mutation,
//!   promotion, provenance endorsement/recall, and DR restore commands
//!   (`init`, `status`, `commit`, `checkout`, `fork`, `merge`, `fold`, `tag`,
//!   `delete`, `promote`, `endorse`, `recall *`, `restore`).
//! - `history_cmds`: read-only history and tree inspection commands (`diff`,
//!   `log`, `blame`).
//! - `ops_cmds`: replication, offline token lifecycle, L0->L1 compaction
//!   delegation, unified catalog garbage collection, and sharded job commands
//!   (`push`, `pull`, `token *`, `compact`, `gc`, `job *`).

mod admin;
mod client;
mod history_cmds;
mod keys;
mod mount;
mod ops_cmds;
mod repo_cmds;

use terrane_sdk::{Domain, FreshnessPolicy, RefName, Selector, Tier};

pub use self::client::ExecOptions;
pub use self::mount::{writable_mount_state_dir, writable_mount_state_path};
use crate::parser::{Failure, Invocation, parse_domain, parse_store_url};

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

/// Parses a CLI `--domain` / `--into` string (accepting both `"public"`,
/// `"private/<name>"`, and bare private domain names `"<name>"` as accepted by
/// `Terrane.Cli.domain?`) into a validated [`terrane_sdk::Domain`].
pub(super) fn parse_cli_domain(raw: &str) -> Result<Domain, CliError> {
    let fmt_dom = parse_domain(raw)
        .ok_or_else(|| CliError::new(Failure::Usage, format!("invalid domain: {raw}")))?;
    let rendered = fmt_dom
        .render()
        .map_err(|err| CliError::new(Failure::Usage, err.to_string()))?;
    Domain::parse(&rendered).map_err(client::map_sdk_error)
}

pub(super) fn selected_domain(inv: &Invocation) -> Result<Domain, CliError> {
    match inv.flag_value("domain") {
        None => Ok(Domain::public()),
        Some(raw) => parse_cli_domain(raw),
    }
}

pub(super) fn selected_ref(inv: &Invocation) -> Result<RefName, CliError> {
    let raw = inv.flag_value("ref").unwrap_or("heads/main");
    RefName::parse(raw).map_err(|_| CliError::new(Failure::Usage, format!("invalid ref: {raw}")))
}

/// Builds the effective provenance [`Selector`] from global `--selector` and
/// `--freshness` flags, if either was provided.
pub(super) fn selected_selector(inv: &Invocation) -> Result<Option<Selector>, CliError> {
    let base_sel = match inv.flag_value("selector") {
        Some(raw) => Some(
            Selector::parse_spec(raw)
                .map_err(|_| CliError::new(Failure::Usage, format!("invalid --selector: {raw}")))?,
        ),
        None => None,
    };
    let freshness_override =
        match inv.flag_value("freshness") {
            Some(raw) => Some(FreshnessPolicy::parse(raw).map_err(|_| {
                CliError::new(Failure::Usage, format!("invalid --freshness: {raw}"))
            })?),
            None => None,
        };

    match (base_sel, freshness_override) {
        (None, None) => Ok(None),
        (Some(sel), Some(fm)) => sel
            .with_freshness(fm)
            .map(Some)
            .map_err(client::map_sdk_error),
        (Some(sel), None) => Ok(Some(sel)),
        (None, Some(fm)) => {
            let tier = Tier::new("default").map_err(client::map_sdk_error)?;
            Selector::builder(fm)
                .tier(tier)
                .build()
                .map(Some)
                .map_err(client::map_sdk_error)
        }
    }
}

pub(super) fn render_path_bytes(path: &[Vec<u8>]) -> String {
    path.iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Dispatches and executes any parsed Terrane CLI [`Invocation`] with explicit
/// [`ExecOptions`], returning the rendered stdout output text.
///
/// Each async command branch is heap-boxed via [`Box::pin`] so the top-level
/// dispatch future remains small even in unoptimized debug test builds.
///
/// # Errors
///
/// Returns [`CliError`] with the canonical [`Failure`] exit code on failure.
pub async fn execute_with_options(
    inv: &Invocation,
    options: &ExecOptions,
) -> Result<String, CliError> {
    match inv.command.words {
        ["init"] => Box::pin(repo_cmds::cmd_init(inv)).await,
        ["status"] => Box::pin(repo_cmds::cmd_status(inv, options)).await,
        ["commit"] => Box::pin(repo_cmds::cmd_commit(inv, options)).await,
        ["checkout"] => Box::pin(repo_cmds::cmd_checkout(inv, options)).await,
        ["fork"] => Box::pin(repo_cmds::cmd_fork(inv, options)).await,
        ["merge"] => Box::pin(repo_cmds::cmd_merge(inv, options)).await,
        ["fold"] => Box::pin(repo_cmds::cmd_fold(inv, options)).await,
        ["diff"] => Box::pin(history_cmds::cmd_diff(inv, options)).await,
        ["log"] => Box::pin(history_cmds::cmd_log(inv, options)).await,
        ["blame"] => Box::pin(history_cmds::cmd_blame(inv, options)).await,
        ["tag"] => Box::pin(repo_cmds::cmd_tag(inv, options)).await,
        ["delete"] => Box::pin(repo_cmds::cmd_delete(inv, options)).await,
        ["promote"] => Box::pin(repo_cmds::cmd_promote(inv, options)).await,
        ["endorse"] => Box::pin(repo_cmds::cmd_endorse(inv, options)).await,
        ["recall", "content"] => Box::pin(repo_cmds::cmd_recall_content(inv, options)).await,
        ["recall", "payload"] => Box::pin(repo_cmds::cmd_recall_payload(inv, options)).await,
        ["recall", "token"] => Box::pin(repo_cmds::cmd_recall_token(inv, options)).await,
        ["restore"] => Box::pin(repo_cmds::cmd_restore(inv)).await,
        ["mount"] => Box::pin(mount::cmd_mount(inv, options)).await,
        ["unmount"] => mount::cmd_unmount(inv),
        ["push"] => Box::pin(ops_cmds::cmd_push(inv, options)).await,
        ["pull"] => Box::pin(ops_cmds::cmd_pull(inv, options)).await,
        ["token", "issue"] => ops_cmds::cmd_token_issue(inv),
        ["token", "attenuate"] => ops_cmds::cmd_token_attenuate(inv),
        ["token", "show"] => ops_cmds::cmd_token_show(inv),
        ["compact"] => Box::pin(ops_cmds::cmd_compact(inv)).await,
        ["gc"] => Box::pin(ops_cmds::cmd_gc(inv)).await,
        ["job", "run"] => Box::pin(ops_cmds::cmd_job_run(inv, options)).await,
        ["job", "status"] => Box::pin(ops_cmds::cmd_job_status(inv)).await,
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
    execute_with_options(inv, &ExecOptions::default()).await
}
