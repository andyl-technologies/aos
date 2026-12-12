//! Local-admin bootstrap socket for provisioning-token management.
//!
//! The server cannot mint its first credential over HTTP (there would be
//! nothing to authenticate with), so token administration happens over a
//! Unix domain socket instead — by default `/run/aos/bootstrap.sock`, set
//! via [`crate::config::BootstrapConfig`].
//!
//! The protocol is newline-delimited JSON: one request object per line,
//! one response object per line. Requests are tagged by an `action` field
//! (`create`, `list`, `revoke`, `rotate`) and map directly onto
//! [`crate::tokens::TokenStore`] operations.
//!
//! Authorization is based on `SO_PEERCRED`: a connecting peer must be root
//! (uid 0) or have a primary GID matching the configured `socket_group`.
//! Unauthorized connections are dropped without a response.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

use crate::routes::AppState;

/// Upper bound for a single bootstrap socket I/O operation (connect, request
/// write, or response read) shared by the daemon and CLI client.
pub const BOOTSTRAP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Request sent over the bootstrap socket (one JSON line per request).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "action")]
pub enum BootstrapRequest {
    /// Create a new provisioning token for the given views/permissions.
    #[serde(rename = "create")]
    Create {
        /// Views authorized for this token.
        views: Vec<String>,
        /// Permissions granted (`read`, `build`).
        permissions: Vec<String>,
        /// Optional lifetime in seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<i64>,
        /// Optional human-readable operator comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment: Option<String>,
    },
    /// List all non-revoked tokens (hashes are never returned).
    #[serde(rename = "list")]
    List,
    /// Permanently revoke a token by ID.
    #[serde(rename = "revoke")]
    Revoke {
        /// Identifier of the token to revoke.
        token_id: String,
    },
    /// Replace a token with a fresh secret, keeping views/permissions; the
    /// old token stays valid for a one-hour grace period.
    #[serde(rename = "rotate")]
    Rotate {
        /// Identifier of the token to rotate.
        token_id: String,
    },
}

/// Response sent back over the bootstrap socket.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct BootstrapResponse {
    /// Whether the bootstrap operation succeeded.
    pub ok: bool,
    /// Human-readable error message when `ok` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Operation-specific JSON payload when `ok` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl BootstrapResponse {
    fn success(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            data: Some(data),
        }
    }

    fn error(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            data: None,
        }
    }
}

/// Starts the bootstrap Unix socket listener and serves it forever.
///
/// This socket allows local administrators (root or members of the configured
/// socket group) to create, list, revoke, and rotate provisioning tokens. A
/// stale socket file at `socket_path` is removed before binding, and each
/// accepted connection is served on its own task. Peers that fail the
/// uid/gid check are silently dropped.
///
/// This function only returns on error; run it as a background task
/// alongside the HTTP listener.
///
/// # Errors
///
/// Returns an error if the socket's parent directory cannot be created, the
/// socket cannot be bound, or `accept` fails.
pub async fn run_bootstrap_listener(state: Arc<AppState>, socket_path: &Path) -> Result<()> {
    // Remove stale socket file if it exists.
    let _ = tokio::fs::remove_file(socket_path).await;

    // Ensure parent directory exists.
    if let Some(parent) = socket_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding bootstrap socket at {}", socket_path.display()))?;

    loop {
        let (stream, _addr) = listener.accept().await?;

        // Check peer credentials for authorization.
        let cred = match stream.peer_cred() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "bootstrap: failed to get peer credentials");
                continue;
            }
        };

        let uid = cred.uid();
        let peer_gid = cred.gid();

        // Authorization: uid == 0 (root) or primary GID matches configured group.
        if uid != 0 {
            let required_gid = match resolve_group_gid(&state.config.bootstrap.socket_group) {
                Some(gid) => gid,
                None => {
                    tracing::warn!(
                        uid,
                        group = %state.config.bootstrap.socket_group,
                        "bootstrap: cannot resolve group, rejecting connection"
                    );
                    continue;
                }
            };
            if peer_gid != required_gid {
                tracing::warn!(
                    uid,
                    peer_gid,
                    required_gid,
                    group = %state.config.bootstrap.socket_group,
                    "bootstrap: peer not in required group, rejecting"
                );
                continue;
            }
        }

        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_bootstrap_connection(stream, &state, uid).await {
                tracing::error!(error = %e, "bootstrap: connection error");
            }
        });
    }
}

/// Serves one accepted connection: reads JSON-line requests until EOF and
/// writes one JSON-line response per request. Malformed request lines get
/// an error response rather than closing the connection.
async fn handle_bootstrap_connection(
    stream: tokio::net::UnixStream,
    state: &AppState,
    caller_uid: u32,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    loop {
        let maybe_line = tokio::time::timeout(BOOTSTRAP_IO_TIMEOUT, lines.next_line())
            .await
            .context("timed out waiting for bootstrap socket request")??;
        let Some(line) = maybe_line else {
            break;
        };
        let response = match serde_json::from_str::<BootstrapRequest>(&line) {
            Ok(req) => handle_request(req, state, caller_uid).await,
            Err(e) => BootstrapResponse::error(format!("invalid request: {e}")),
        };

        let mut json = serde_json::to_string(&response)?;
        json.push('\n');
        tokio::time::timeout(BOOTSTRAP_IO_TIMEOUT, writer.write_all(json.as_bytes()))
            .await
            .context("timed out writing bootstrap socket response")??;
    }

    Ok(())
}

/// Dispatches a single bootstrap request to the token store and converts
/// the outcome (including failures) into a [`BootstrapResponse`].
async fn handle_request(
    req: BootstrapRequest,
    state: &AppState,
    caller_uid: u32,
) -> BootstrapResponse {
    match req {
        BootstrapRequest::Create {
            views,
            permissions,
            expires_in,
            comment,
        } => {
            tracing::info!(uid = caller_uid, views = ?views, permissions = ?permissions, "bootstrap: token create requested");

            let expires_at = match expires_in {
                Some(secs) => {
                    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                        Ok(d) => Some(d.as_secs() as i64 + secs),
                        Err(_) => {
                            return BootstrapResponse::error("system clock error");
                        }
                    }
                }
                None => None,
            };

            match state.tokens.create_token(
                &views,
                &permissions,
                Some(caller_uid),
                expires_at,
                comment.as_deref(),
            ) {
                Ok((secret, record)) => BootstrapResponse::success(serde_json::json!({
                    "token": secret,
                    "id": record.id,
                    "views": record.views,
                    "permissions": record.permissions,
                    "expires_at": record.expires_at,
                })),
                Err(e) => {
                    tracing::error!(uid = caller_uid, error = %e, "bootstrap: token creation failed");
                    BootstrapResponse::error(format!("creating token: {e}"))
                }
            }
        }
        BootstrapRequest::List => match state.tokens.list_tokens() {
            Ok(records) => {
                let items: Vec<serde_json::Value> = records
                    .into_iter()
                    .map(|r| {
                        serde_json::json!({
                            "id": r.id,
                            "views": r.views,
                            "permissions": r.permissions,
                            "created_at": r.created_at,
                            "expires_at": r.expires_at,
                            "comment": r.comment,
                        })
                    })
                    .collect();
                BootstrapResponse::success(serde_json::json!({ "tokens": items }))
            }
            Err(e) => {
                tracing::error!(uid = caller_uid, error = %e, "bootstrap: token listing failed");
                BootstrapResponse::error(format!("listing tokens: {e}"))
            }
        },
        BootstrapRequest::Revoke { token_id } => {
            tracing::info!(uid = caller_uid, token_id = %token_id, "bootstrap: token revoke requested");
            match state.tokens.revoke_token(&token_id) {
                Ok(true) => BootstrapResponse::success(serde_json::json!({ "revoked": token_id })),
                Ok(false) => BootstrapResponse::error("token not found"),
                Err(e) => {
                    tracing::error!(uid = caller_uid, token_id = %token_id, error = %e, "bootstrap: token revocation failed");
                    BootstrapResponse::error(format!("revoking token: {e}"))
                }
            }
        }
        BootstrapRequest::Rotate { token_id } => {
            tracing::info!(uid = caller_uid, token_id = %token_id, "bootstrap: token rotate requested");
            match state.tokens.rotate_token(&token_id) {
                Ok(Some((secret, record))) => BootstrapResponse::success(serde_json::json!({
                    "token": secret,
                    "id": record.id,
                    "old_id": token_id,
                    "views": record.views,
                    "permissions": record.permissions,
                    "expires_at": record.expires_at,
                })),
                Ok(None) => BootstrapResponse::error("token not found"),
                Err(e) => {
                    tracing::error!(uid = caller_uid, token_id = %token_id, error = %e, "bootstrap: token rotation failed");
                    BootstrapResponse::error(format!("rotating token: {e}"))
                }
            }
        }
    }
}

/// Resolves a Unix group name to its GID by reading `/etc/group`.
///
/// Returns `None` if the file cannot be read or the group is not listed.
fn resolve_group_gid(group_name: &str) -> Option<u32> {
    const MAX_ETC_GROUP_BYTES: usize = 1024 * 1024;
    let bytes = aos_fs::read_regular(
        Path::new("/etc/group"),
        aos_fs::RegularReadOptions::follow(MAX_ETC_GROUP_BYTES),
    )
    .ok()?;
    let contents = String::from_utf8(bytes).ok()?;
    for line in contents.lines() {
        // Format: group_name:password:GID:user_list
        let fields: Vec<&str> = line.splitn(4, ':').collect();
        if fields.len() >= 3 && fields[0] == group_name {
            return fields[2].parse().ok();
        }
    }
    None
}
