//! `aos token` — manage provisioning tokens on a local AOS server.
//!
//! Talks to the running `aos serve` daemon over its *bootstrap* Unix
//! socket (`run/bootstrap.sock` under the AOS root) using a simple
//! newline-delimited JSON request/response protocol. Because socket
//! access implies local root-level trust, no further authentication is
//! required — this is how the first token is minted on a fresh server.
//!
//! Subcommands: `create` (mint a token for one or more views), `list`,
//! `revoke`, and `rotate` (revoke with a one-hour grace period and mint
//! a replacement). Token secrets are displayed exactly once, at
//! creation/rotation time.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use crate::cli::TokenCmd;
use crate::error::CliError;
use aos_build_server::bootstrap::{BOOTSTRAP_IO_TIMEOUT, BootstrapRequest, BootstrapResponse};
use aos_cli_ui::output::Printer;

const DEFAULT_SERVE_CONFIG: &str = "/etc/aos/serve.toml";

/// Maximum newline-delimited JSON response size accepted from the bootstrap socket (1 MiB).
const MAX_BOOTSTRAP_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Resolves the `aos serve` bootstrap Unix socket path.
///
/// Precedence:
/// 1. Explicit `--socket <PATH>` (or `AOS_BOOTSTRAP_SOCKET`).
/// 2. Explicit `--config <PATH>` (`[bootstrap].socket` in `serve.toml`; fails if missing).
/// 3. Default `/etc/aos/serve.toml` if present on disk.
/// 4. `<AOS_SERVER_STATE_DIR|AOS_ROOT>/run/bootstrap.sock` when a server state root
///    override is set, or if that path already exists.
/// 5. `aos_build_server::config::ServerConfig::default().bootstrap.socket`
///    (`/run/aos/bootstrap.sock`).
///
/// # Errors
///
/// Returns an error if an explicitly supplied `--config` file does not exist or
/// cannot be parsed.
pub fn resolve_socket_path(socket: Option<&Path>, config: Option<&Path>) -> Result<PathBuf> {
    let default_config = Path::new(DEFAULT_SERVE_CONFIG);
    let has_root_env = std::env::var("AOS_SERVER_STATE_DIR")
        .ok()
        .is_some_and(|v| !v.is_empty())
        || std::env::var("AOS_ROOT")
            .ok()
            .is_some_and(|v| !v.is_empty());
    resolve_socket_path_with_inputs(
        socket,
        config,
        default_config,
        &aos_build_server::aos_root(),
        has_root_env,
    )
}

fn resolve_socket_path_with_inputs(
    socket: Option<&Path>,
    config: Option<&Path>,
    default_config: &Path,
    server_root: &Path,
    has_root_env: bool,
) -> Result<PathBuf> {
    if let Some(socket) = socket {
        if socket.as_os_str().is_empty() {
            return Err(CliError::invalid_argument(
                "--socket path must not be empty",
            ));
        }
        return Ok(socket.to_path_buf());
    }

    if let Some(config_path) = config {
        if !config_path.exists() {
            return Err(CliError::invalid_argument(format!(
                "server config file not found: {}",
                config_path.display()
            )));
        }
        let cfg = aos_build_server::config::load_config(config_path)
            .context("loading server configuration for bootstrap socket")?;
        return Ok(cfg.bootstrap.socket);
    }

    if default_config.exists() {
        let cfg = aos_build_server::config::load_config(default_config)
            .context("loading default server configuration for bootstrap socket")?;
        return Ok(cfg.bootstrap.socket);
    }

    let root_socket = server_root.join("run/bootstrap.sock");
    if has_root_env || root_socket.exists() {
        return Ok(root_socket);
    }

    Ok(aos_build_server::config::ServerConfig::default()
        .bootstrap
        .socket)
}

/// `aos token` — manage provisioning tokens via the bootstrap socket.
///
/// # Errors
///
/// Returns an error if the bootstrap socket is unreachable (is
/// `aos serve` running?), if the request is malformed (e.g. an invalid
/// `--expires` duration), or if the server reports a failure.
pub async fn run(printer: &Printer, command: &TokenCmd, socket_path: &Path) -> Result<()> {
    match command {
        TokenCmd::Create {
            view,
            permissions,
            expires,
            comment,
        } => {
            create(
                printer,
                socket_path,
                view,
                permissions,
                expires,
                comment.as_deref(),
            )
            .await
        }
        TokenCmd::List => list(printer, socket_path).await,
        TokenCmd::Revoke { token_id } => revoke(printer, socket_path, token_id).await,
        TokenCmd::Rotate { token_id } => rotate(printer, socket_path, token_id).await,
    }
}

/// Send one typed [`BootstrapRequest`] over the bootstrap socket with a
/// bounded timeout and return the response's `data` field; an `ok: false`
/// response becomes an error carrying the server's message.
async fn send_request(socket_path: &Path, request: &BootstrapRequest) -> Result<serde_json::Value> {
    let exchange = async {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "connecting to bootstrap socket at {}",
                socket_path.display()
            )
        })?;

        let (reader, mut writer) = stream.into_split();

        let mut json = serde_json::to_string(request)?;
        json.push('\n');
        writer.write_all(json.as_bytes()).await?;
        writer.shutdown().await?;

        let mut limited = BufReader::new(reader.take(MAX_BOOTSTRAP_RESPONSE_BYTES));
        let mut line = String::new();
        let read = limited.read_line(&mut line).await?;
        if read == 0 {
            anyhow::bail!("no response from bootstrap socket");
        }
        if read as u64 == MAX_BOOTSTRAP_RESPONSE_BYTES && !line.ends_with('\n') {
            anyhow::bail!(
                "bootstrap socket response exceeds {MAX_BOOTSTRAP_RESPONSE_BYTES}-byte limit"
            );
        }

        let resp: BootstrapResponse = serde_json::from_str(line.trim_end_matches(['\r', '\n']))
            .context("invalid response from bootstrap socket")?;

        if !resp.ok {
            let err = resp.error.as_deref().unwrap_or("unknown error");
            anyhow::bail!("{err}");
        }

        Ok(resp.data.unwrap_or(serde_json::Value::Null))
    };

    tokio::time::timeout(BOOTSTRAP_IO_TIMEOUT, exchange)
        .await
        .with_context(|| {
            format!(
                "timed out after {}s communicating with bootstrap socket at {}",
                BOOTSTRAP_IO_TIMEOUT.as_secs(),
                socket_path.display()
            )
        })?
}

/// `aos token create` — mint a token and print its id and secret (shown
/// only this once).
async fn create(
    printer: &Printer,
    socket_path: &Path,
    views: &[String],
    permissions: &str,
    expires: &Option<String>,
    comment: Option<&str>,
) -> Result<()> {
    if views.is_empty() || views.iter().any(|v| v.trim().is_empty()) {
        return Err(CliError::invalid_argument(
            "--view must contain at least one non-empty view name",
        ));
    }

    let perms: Vec<&str> = permissions
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if perms.is_empty() {
        return Err(CliError::invalid_argument(
            "--permissions must specify at least one permission (e.g., \"read,build\")",
        ));
    }
    for perm in &perms {
        if !matches!(*perm, "read" | "build") {
            return Err(CliError::invalid_argument(format!(
                "invalid permission '{perm}' for --permissions (expected 'read' or 'build')"
            )));
        }
    }

    let expires_in: Option<i64> = match expires {
        Some(s) => {
            let dur: std::time::Duration = s
                .parse::<humantime::Duration>()
                .map_err(|err| {
                    CliError::invalid_argument(format!(
                        "invalid duration for --expires '{s}': {err}"
                    ))
                })?
                .into();
            if dur.as_secs() == 0 {
                return Err(CliError::invalid_argument(
                    "--expires duration must be at least 1s",
                ));
            }
            let secs = i64::try_from(dur.as_secs()).map_err(|_| {
                CliError::invalid_argument(format!("--expires duration '{s}' is too large"))
            })?;
            Some(secs)
        }
        None => None,
    };

    let req = BootstrapRequest::Create {
        views: views.to_vec(),
        permissions: perms.into_iter().map(str::to_owned).collect(),
        expires_in,
        comment: comment.map(str::to_owned),
    };

    let data = send_request(socket_path, &req).await?;

    if printer.json_if_active(&data) {
        return Ok(());
    }

    let token = data.get("token").and_then(|v| v.as_str()).unwrap_or("???");
    let id = data.get("id").and_then(|v| v.as_str()).unwrap_or("???");

    printer.header("Token created");
    printer.plain(&format!("  ID:    {id}"));
    printer.plain(&format!("  Token: {token}"));
    printer.plain("");
    printer.plain("  Store this token securely. It will NOT be shown again.");

    Ok(())
}

/// `aos token list` — print id, views, permissions, and comment for each
/// active token (secrets are never shown).
async fn list(printer: &Printer, socket_path: &Path) -> Result<()> {
    let data = send_request(socket_path, &BootstrapRequest::List).await?;

    if printer.json_if_active(&data) {
        return Ok(());
    }

    let tokens = data
        .get("tokens")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    if tokens.is_empty() {
        printer.info("No provisioning tokens found.");
        return Ok(());
    }

    printer.header("Provisioning tokens:");
    for t in &tokens {
        let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("???");
        let views = t
            .get("views")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let perms = t
            .get("permissions")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let comment = t.get("comment").and_then(|v| v.as_str()).unwrap_or("-");

        printer.plain(&format!(
            "  {id}  views={views}  perms={perms}  comment={comment}"
        ));
    }

    Ok(())
}

/// `aos token revoke` — invalidate a token by id.
async fn revoke(printer: &Printer, socket_path: &Path, token_id: &str) -> Result<()> {
    if token_id.trim().is_empty() {
        return Err(CliError::invalid_argument("--token-id must not be empty"));
    }
    let req = BootstrapRequest::Revoke {
        token_id: token_id.to_owned(),
    };
    let data = send_request(socket_path, &req).await?;

    if printer.json_if_active(&data) {
        return Ok(());
    }

    printer.success(&format!("Token {token_id} revoked"));
    Ok(())
}

/// `aos token rotate` — revoke the old token (1h grace period) and mint
/// a replacement, printing the new id and secret.
async fn rotate(printer: &Printer, socket_path: &Path, token_id: &str) -> Result<()> {
    if token_id.trim().is_empty() {
        return Err(CliError::invalid_argument("--token-id must not be empty"));
    }
    let req = BootstrapRequest::Rotate {
        token_id: token_id.to_owned(),
    };
    let data = send_request(socket_path, &req).await?;

    if printer.json_if_active(&data) {
        return Ok(());
    }

    let new_token = data.get("token").and_then(|v| v.as_str()).unwrap_or("???");
    let new_id = data.get("id").and_then(|v| v.as_str()).unwrap_or("???");

    printer.header("Token rotated");
    printer.plain(&format!(
        "  Old ID: {token_id}  (revoked with 1h grace period)"
    ));
    printer.plain(&format!("  New ID: {new_id}"));
    printer.plain(&format!("  Token:  {new_token}"));
    printer.plain("");
    printer.plain("  Store this token securely. It will NOT be shown again.");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_resolution_honors_explicit_socket_config_and_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_default = dir.path().join("no-default-serve.toml");
        let custom_config = dir.path().join("serve.toml");
        std::fs::write(
            &custom_config,
            "[bootstrap]\nsocket = \"/tmp/custom-bootstrap.sock\"\n",
        )
        .expect("write serve.toml");
        let root = dir.path().join("server-root");

        // 1. Explicit --socket wins over --config.
        let explicit = resolve_socket_path_with_inputs(
            Some(Path::new("/tmp/override.sock")),
            Some(&custom_config),
            &missing_default,
            &root,
            true,
        )
        .expect("explicit socket");
        assert_eq!(explicit, PathBuf::from("/tmp/override.sock"));

        // 2. Explicit --config reads [bootstrap].socket.
        let from_config = resolve_socket_path_with_inputs(
            None,
            Some(&custom_config),
            &missing_default,
            &root,
            true,
        )
        .expect("config socket");
        assert_eq!(from_config, PathBuf::from("/tmp/custom-bootstrap.sock"));

        // 3. Missing explicit --config errors rather than silently falling back.
        assert!(
            resolve_socket_path_with_inputs(
                None,
                Some(&dir.path().join("missing.toml")),
                &missing_default,
                &root,
                false,
            )
            .is_err()
        );

        // 4. Default serve.toml used when present.
        let from_default_config =
            resolve_socket_path_with_inputs(None, None, &custom_config, &root, false)
                .expect("default serve.toml socket");
        assert_eq!(
            from_default_config,
            PathBuf::from("/tmp/custom-bootstrap.sock")
        );

        // 5. Server state root env falls back to <root>/run/bootstrap.sock.
        let from_env_root =
            resolve_socket_path_with_inputs(None, None, &missing_default, &root, true)
                .expect("root env socket");
        assert_eq!(from_env_root, root.join("run/bootstrap.sock"));

        // 6. Bare default matches ServerConfig default (/run/aos/bootstrap.sock).
        let bare_default =
            resolve_socket_path_with_inputs(None, None, &missing_default, &root, false)
                .expect("bare default socket");
        assert_eq!(bare_default, PathBuf::from("/run/aos/bootstrap.sock"));
    }
}
