//! Authentication and transfer-engine tuning options for cache backends.
//!
//! Maps CLI-supplied [`AuthOptions`] and [`TransferOptions`] into an
//! [`aos_transfer::TransferEngine`] configured with per-host credentials and
//! timeout / minimum-speed limits.

use std::sync::Arc;
use std::time::Duration;

use aos_transfer::{TransferEngine, TransferEngineConfig};

/// Authentication options collected from CLI flags.
///
/// All fields are optional; which subset is consulted depends on the URL
/// scheme of the cache (see [`super::from_url`]).
#[derive(Debug, Clone, Default)]
pub struct AuthOptions {
    /// Explicit provider network policy and durable retry custody for Hub uploads.
    #[cfg(unix)]
    pub direct_upload: aos_hub_client::DirectUploadOptions,
    /// Explicit Hub metadata origin for registry publication destinations.
    pub hub_origin: Option<String>,
    /// Explicit registry selector resolved by authenticated Hub publication APIs.
    pub hub_registry: Option<String>,
    // HTTP
    /// AOS provisioning token. Presence marks the target as an AOS
    /// server: the backend exchanges it for a JWT and enables the AOS
    /// API (query-missing, pack upload).
    pub token: Option<String>,
    /// AOS server view name (the path component of the cache URL, e.g.
    /// `default`).
    pub view: String,
    /// Username for HTTP basic auth (paired with `http_password`).
    pub http_user: Option<String>,
    /// Password for HTTP basic auth (paired with `http_user`).
    pub http_password: Option<String>,
    /// Extra `Name: value` headers added to every HTTP request. When no
    /// other HTTP credential is set, the first entry also serves as a
    /// header credential.
    pub headers: Vec<String>,

    // S3
    /// AWS region for SigV4 signing (default `us-east-1`).
    pub s3_region: Option<String>,
    /// AWS shared-config profile to take credentials from.
    pub s3_profile: Option<String>,
    /// Custom S3 endpoint URL (for S3-compatible object stores).
    pub s3_endpoint: Option<String>,

    // SFTP
    /// Path to an SSH private key file. When unset, the SSH agent is
    /// used.
    pub ssh_key: Option<String>,
    /// SSH password. Takes precedence over key/agent authentication.
    pub ssh_password: Option<String>,
    /// Whether to prompt interactively for the SSH password.
    pub ssh_ask_pass: bool,
}

/// Transport and streaming tuning options for cache operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferOptions {
    /// Preferred resumable / multipart upload chunk size in bytes.
    pub chunk_size: Option<u64>,
    /// Per-stream I/O buffer size in bytes.
    pub buffer_size: Option<usize>,
    /// Per-connection timeout.
    pub connect_timeout: Option<Duration>,
    /// Minimum transfer speed in bytes/sec (`Some(0)` or `None` disables enforcement).
    pub min_speed: Option<u64>,
}

/// Builds a [`TransferEngineConfig`] from cache [`TransferOptions`].
pub fn transfer_engine_config(options: &TransferOptions) -> TransferEngineConfig {
    let mut config = TransferEngineConfig::default();
    if let Some(timeout) = options.connect_timeout {
        config.pool.connect_timeout = timeout;
    }
    if let Some(min_speed) = options.min_speed {
        config.min_speed = (min_speed > 0).then_some(min_speed);
    }
    config
}

/// Creates a shared `TransferEngine` for a backend URL with credentials
/// pre-registered and transfer tuning applied.
pub(super) fn create_engine(
    url: &str,
    auth: &AuthOptions,
    transfer: &TransferOptions,
) -> Arc<TransferEngine> {
    let engine = TransferEngine::new(transfer_engine_config(transfer));
    apply_auth_to_engine(&engine, url, auth);
    Arc::new(engine)
}

/// Maps [`AuthOptions`] to `aos_transfer` credentials and registers them on
/// the engine's per-host auth store.
///
/// The credential kind follows the URL scheme: bearer/basic/header for
/// HTTP(S), AWS SigV4 for `s3`, and SSH password or key/agent for
/// `sftp`/`ssh`. Unparseable URLs and unknown schemes register nothing.
fn apply_auth_to_engine(engine: &TransferEngine, url: &str, auth: &AuthOptions) {
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()));

    let Some(host) = host else { return };

    let scheme = url::Url::parse(url)
        .ok()
        .map(|u| u.scheme().to_string())
        .unwrap_or_default();

    match scheme.as_str() {
        "http" | "https" => {
            if let Some(ref token) = auth.token {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Bearer {
                        token: token.clone(),
                        refresh: None,
                    },
                );
            } else if let (Some(user), Some(pass)) = (&auth.http_user, &auth.http_password) {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Basic {
                        username: user.clone(),
                        password: pass.clone(),
                    },
                );
            }
            // Custom headers: use the first one as a Header credential if present.
            if auth.token.is_none()
                && auth.http_user.is_none()
                && !auth.headers.is_empty()
                && let Some((k, v)) = auth.headers[0].split_once(':')
            {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::Header {
                        name: k.trim().to_string(),
                        value: v.trim().to_string(),
                    },
                );
            }
        }
        "s3" => {
            engine.auth().set(
                &host,
                aos_transfer::Credential::AwsSigV4 {
                    region: auth
                        .s3_region
                        .clone()
                        .unwrap_or_else(|| "us-east-1".to_string()),
                    profile: auth.s3_profile.clone(),
                    endpoint: auth.s3_endpoint.clone(),
                },
            );
        }
        "sftp" | "ssh" => {
            if let Some(ref password) = auth.ssh_password {
                let username = url::Url::parse(url)
                    .ok()
                    .and_then(|u| {
                        if u.username().is_empty() {
                            None
                        } else {
                            Some(u.username().to_string())
                        }
                    })
                    .or_else(|| std::env::var("USER").ok())
                    .unwrap_or_else(|| "root".to_string());
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::SshPassword {
                        username,
                        password: password.clone(),
                    },
                );
            } else {
                engine.auth().set(
                    &host,
                    aos_transfer::Credential::SshKey {
                        key_path: auth.ssh_key.as_ref().map(std::path::PathBuf::from),
                        password: None,
                        use_agent: true,
                    },
                );
            }
        }
        _ => {}
    }
}
