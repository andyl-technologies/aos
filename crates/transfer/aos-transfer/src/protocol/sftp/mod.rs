//! SFTP/SSH protocol implementation.
//!
//! Uses `ssh2` for SFTP operations. Since ssh2 is synchronous,
//! all operations are wrapped with `tokio::task::spawn_blocking`.
//! Reads and writes use 32KB chunked I/O to avoid buffering entire
//! files in memory.
//!
//! Supports:
//! - SFTP read/write/stat (chunked)
//! - Atomic writes (temp sibling + rename) so readers never observe a
//!   partially written object
//! - Conditional writes (`If-Match` / `If-None-Match: *`) serialized by an
//!   exclusive-create lock file; see [`super::conditional`]
//! - SSH key + agent + password authentication
//! - Idle session eviction
//!
//! The write paths live in the private `atomic` submodule, whose docs cover
//! replacement on SFTPv3 servers and manual testing.

mod atomic;
mod io;
mod session;
mod stream;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use ssh2::Session;

use super::conditional::{LOCK_WAIT, WritePrecondition};
use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::types::{Method, TransferBody, TransferRequest, TransferResult};

pub use session::HostKeyPolicy;

/// Size of read/write chunks for SFTP I/O.
pub(super) const SFTP_CHUNK_SIZE: usize = 32 * 1024; // 32KB

/// Bounded channel capacity (in 32 KiB chunks) between blocking SFTP readers
/// and async consumers, capping in-flight stream memory at 512 KiB.
pub(super) const SFTP_STREAM_CHANNEL_CAPACITY: usize = 16;

/// Default TCP connect timeout for SFTP connections.
const DEFAULT_SFTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default SSH/SFTP I/O timeout.
const DEFAULT_SFTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// SFTP protocol handler.
///
/// SSH sessions are cached per `(host, port, user, credential_fingerprint)` and
/// reused across transfers; sessions idle longer than the configured timeout
/// are evicted on the next access. Because the underlying `ssh2` library is
/// synchronous, all remote I/O runs on the Tokio blocking thread pool.
pub struct SftpProtocol {
    /// Cached sessions keyed by `(host, port, user, cred_fingerprint)`.
    sessions: Arc<Mutex<BTreeMap<session::SessionKey, session::CachedSession>>>,
    /// Idle timeout for cached sessions.
    idle_timeout: Duration,
    /// TCP connection timeout.
    connect_timeout: Duration,
    /// Per-operation SSH/SFTP I/O timeout.
    io_timeout: Duration,
    /// Server host-key verification policy.
    host_key_policy: HostKeyPolicy,
}

impl SftpProtocol {
    /// Create a new SFTP protocol handler with default idle timeout (90s)
    /// and strict `known_hosts` verification.
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
            idle_timeout: Duration::from_secs(90),
            connect_timeout: DEFAULT_SFTP_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_SFTP_IO_TIMEOUT,
            host_key_policy: HostKeyPolicy::VerifyKnownHosts,
        }
    }

    /// Create a new SFTP protocol handler with a custom idle timeout.
    pub fn with_idle_timeout(idle_timeout: Duration) -> Self {
        Self {
            idle_timeout,
            ..Self::new()
        }
    }

    /// Configure the SSH server host-key verification policy.
    #[must_use]
    pub fn with_host_key_policy(mut self, policy: HostKeyPolicy) -> Self {
        self.host_key_policy = policy;
        self
    }

    /// Configure TCP connect and SSH I/O timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, io_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.io_timeout = io_timeout;
        self
    }

    /// Get or create an SSH session for the given host off the Tokio async
    /// worker pool, evicting idle sessions.
    async fn get_session_async(
        &self,
        host: &str,
        port: u16,
        username: Option<&str>,
        auth: Option<&Credential>,
    ) -> Result<Arc<Mutex<Session>>> {
        let sessions = Arc::clone(&self.sessions);
        let idle_timeout = self.idle_timeout;
        let connect_timeout = self.connect_timeout;
        let io_timeout = self.io_timeout;
        let host_key_policy = self.host_key_policy;
        let host = host.to_owned();
        let username = username.map(str::to_owned);
        let auth = auth.cloned();

        tokio::task::spawn_blocking(move || {
            session::get_or_create_session(&session::SessionConnectParams {
                sessions_cache: &sessions,
                idle_timeout,
                connect_timeout,
                io_timeout,
                host_key_policy,
                host: &host,
                port,
                username: username.as_deref(),
                auth: auth.as_ref(),
            })
        })
        .await
        .context("SFTP session task panicked")?
    }
}

impl Default for SftpProtocol {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Protocol for SftpProtocol {
    async fn execute(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let (host, port, username, remote_path) = session::parse_url(&request.url)?;

        let session = self
            .get_session_async(&host, port, username.as_deref(), auth)
            .await?;

        if request.method == Method::Put
            && let Some(precondition) = WritePrecondition::from_headers(&request.headers)?
        {
            const DEFAULT_MAX_CONDITIONAL_PUT_BYTES: usize = 64 * 1024 * 1024;
            let data = match &request.body {
                Some(TransferBody::Bytes(data)) => data.clone(),
                Some(TransferBody::File(path)) => {
                    let source = path.clone();
                    let max_bytes = request
                        .maximum_bytes
                        .and_then(|limit| usize::try_from(limit).ok())
                        .unwrap_or(DEFAULT_MAX_CONDITIONAL_PUT_BYTES);
                    tokio::task::spawn_blocking(move || {
                        aos_fs::read_regular(&source, aos_fs::RegularReadOptions::follow(max_bytes))
                    })
                    .await
                    .context("joining conditional SFTP upload read task")?
                    .with_context(|| format!("reading {}", path.display()))?
                }
                Some(TransferBody::Stream(_)) => {
                    anyhow::bail!("stream body not supported for conditional SFTP writes");
                }
                None => Vec::new(),
            };
            return atomic::conditional_put(session, remote_path, data, precondition, LOCK_WAIT)
                .await;
        }

        match request.method {
            Method::Get => stream::execute_get(session, remote_path, &request.output).await,
            Method::Put => stream::execute_put(session, remote_path, request).await,
            Method::Head => stream::execute_head(session, remote_path).await,
            Method::Delete => stream::execute_delete(session, remote_path).await,
            Method::Post => anyhow::bail!("POST is not supported by the SFTP protocol"),
        }
    }

    async fn stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        if request.method != Method::Get {
            // Non-GET: use default fallback.
            let result = self.execute(request, auth).await?;
            let body_bytes = result.body.clone().unwrap_or_default();
            let stream: ByteStream = Box::pin(futures_util::stream::once(async move {
                Ok(Bytes::from(body_bytes))
            }));
            return Ok((result, stream));
        }

        let (host, port, username, remote_path) = session::parse_url(&request.url)?;
        let session = self
            .get_session_async(&host, port, username.as_deref(), auth)
            .await?;

        stream::stream_get(session, remote_path).await
    }

    fn supports_resume(&self) -> bool {
        false
    }

    fn supports_multipart(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn test_parse_url() {
        let (host, port, user, path) =
            session::parse_url("sftp://user@host.example.com:2222/home/user/file.txt").unwrap();
        assert_eq!(host, "host.example.com");
        assert_eq!(port, 2222);
        assert_eq!(user, Some("user".to_string()));
        assert_eq!(path, "/home/user/file.txt");
    }

    #[test]
    fn test_parse_url_defaults() {
        let (host, port, user, path) = session::parse_url("sftp://host.com/path/file.txt").unwrap();
        assert_eq!(host, "host.com");
        assert_eq!(port, 22);
        assert_eq!(user, None);
        assert_eq!(path, "/path/file.txt");
    }

    #[test]
    fn test_parse_url_ssh_scheme() {
        let (host, port, _, path) = session::parse_url("ssh://host.com/path").unwrap();
        assert_eq!(host, "host.com");
        assert_eq!(port, 22);
        assert_eq!(path, "/path");
    }

    #[test]
    fn test_parse_url_no_path() {
        assert!(session::parse_url("sftp://host.com/").is_err());
    }

    #[test]
    fn test_parse_url_redacts_credentials_in_errors() {
        let secret = "s3cr3t-password";
        for bad_url in [
            format!("sftp://alice:{secret}@host.example/"),
            format!("sftp://alice:{secret}@:badport/file.txt"),
        ] {
            let err = session::parse_url(&bad_url).unwrap_err();
            let rendered = format!("{err:#}");
            assert!(
                !rendered.contains(secret),
                "SFTP error leaked credential: {rendered}"
            );
        }
    }

    #[test]
    fn test_idle_timeout_config() {
        let proto = SftpProtocol::with_idle_timeout(Duration::from_secs(30));
        assert_eq!(proto.idle_timeout, Duration::from_secs(30));
        assert_eq!(proto.host_key_policy, HostKeyPolicy::VerifyKnownHosts);
    }

    #[test]
    fn test_session_key_isolates_user_and_credentials() {
        let k1 = session::session_key("host.example", 22, Some("alice"), None);
        let k2 = session::session_key("host.example", 22, Some("bob"), None);
        assert_ne!(k1, k2);

        let c1 = Credential::SshKey {
            key_path: Some(PathBuf::from("/tmp/key1")),
            password: None,
            use_agent: false,
        };
        let c2 = Credential::SshKey {
            key_path: Some(PathBuf::from("/tmp/key2")),
            password: None,
            use_agent: false,
        };
        assert_ne!(
            session::session_key("host.example", 22, Some("alice"), Some(&c1)),
            session::session_key("host.example", 22, Some("alice"), Some(&c2)),
        );
    }
}
