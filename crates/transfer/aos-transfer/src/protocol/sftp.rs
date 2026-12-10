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

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use digest::Digest as _;
use sha2::Sha256;
use ssh2::Session;

use super::conditional::{WritePrecondition, LOCK_WAIT};
use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::types::{
    Method, TransferBody, TransferOutput, TransferRequest, TransferResult, TransferSink,
};

/// Size of read/write chunks for SFTP I/O.
const SFTP_CHUNK_SIZE: usize = 32 * 1024; // 32KB

/// Bounded channel capacity (in 32 KiB chunks) between blocking SFTP readers
/// and async consumers, capping in-flight stream memory at 512 KiB.
const SFTP_STREAM_CHANNEL_CAPACITY: usize = 16;

/// Default TCP connect timeout for SFTP connections.
const DEFAULT_SFTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default SSH/SFTP I/O timeout.
const DEFAULT_SFTP_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Policy controlling SSH server host-key verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostKeyPolicy {
    /// Require the remote server's host key to match an entry in
    /// `~/.ssh/known_hosts` (or `/etc/ssh/ssh_known_hosts`).
    #[default]
    VerifyKnownHosts,
    /// Skip host-key verification (insecure; only for explicit opt-in).
    InsecureAcceptAny,
}

/// Cache key isolating SFTP sessions by endpoint, resolved user, and credential.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SessionKey {
    host: String,
    port: u16,
    user: String,
    cred_fingerprint: String,
}

/// A cached session with last-used timestamp for idle eviction.
struct CachedSession {
    session: Arc<Mutex<Session>>,
    last_used: Instant,
}

/// SFTP protocol handler.
///
/// SSH sessions are cached per `(host, port, user, credential_fingerprint)` and
/// reused across transfers; sessions idle longer than the configured timeout
/// are evicted on the next access. Because the underlying `ssh2` library is
/// synchronous, all remote I/O runs on the Tokio blocking thread pool.
pub struct SftpProtocol {
    /// Cached sessions keyed by `(host, port, user, cred_fingerprint)`.
    sessions: Arc<Mutex<BTreeMap<SessionKey, CachedSession>>>,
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

    /// Parse an SFTP URL into (host, port, username, path).
    ///
    /// The port defaults to 22 and the username to `None` when absent.
    /// Fails if the URL is malformed, has no host, or has an empty
    /// (`""` or `"/"`) path.
    fn parse_url(url: &str) -> Result<(String, u16, Option<String>, String)> {
        let parsed = url::Url::parse(url)
            .with_context(|| format!("invalid SFTP URL: {}", aos_http::url::redact_url(url)))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| {
                anyhow::anyhow!("SFTP URL must have host: {}", aos_http::url::redact_url(url))
            })?
            .to_string();

        let port = parsed.port().unwrap_or(22);

        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };

        let path = parsed.path().to_string();
        if path.is_empty() || path == "/" {
            anyhow::bail!(
                "SFTP URL must have a path: {}",
                aos_http::url::redact_url(url)
            );
        }

        Ok((host, port, username, path))
    }

    fn resolve_user(username: Option<&str>, auth: Option<&Credential>) -> String {
        if let Some(Credential::SshPassword { username: u, .. }) = auth {
            return u.clone();
        }
        username
            .map(str::to_string)
            .or_else(|| std::env::var("USER").ok())
            .unwrap_or_else(|| "root".to_string())
    }

    fn credential_fingerprint(auth: Option<&Credential>) -> String {
        let mut hasher = Sha256::new();
        match auth {
            None => hasher.update(b"none"),
            Some(Credential::SshKey {
                key_path,
                password,
                use_agent,
            }) => {
                hasher.update(b"ssh_key\0");
                if let Some(path) = key_path {
                    hasher.update(path.to_string_lossy().as_bytes());
                }
                hasher.update(b"\0");
                if let Some(pw) = password {
                    hasher.update(pw.as_bytes());
                }
                hasher.update([u8::from(*use_agent)]);
            }
            Some(Credential::SshPassword { username, password }) => {
                hasher.update(b"ssh_password\0");
                hasher.update(username.as_bytes());
                hasher.update(b"\0");
                hasher.update(password.as_bytes());
            }
            Some(_) => hasher.update(b"other"),
        }
        hex::encode(hasher.finalize())
    }

    fn session_key(
        host: &str,
        port: u16,
        username: Option<&str>,
        auth: Option<&Credential>,
    ) -> SessionKey {
        SessionKey {
            host: host.to_ascii_lowercase(),
            port,
            user: Self::resolve_user(username, auth),
            cred_fingerprint: Self::credential_fingerprint(auth),
        }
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
            Self::get_or_create_session(
                &sessions,
                idle_timeout,
                connect_timeout,
                io_timeout,
                host_key_policy,
                &host,
                port,
                username.as_deref(),
                auth.as_ref(),
            )
        })
        .await
        .context("SFTP session task panicked")?
    }

    /// Synchronous helper executed on the blocking pool to fetch or establish
    /// a cached SSH session.
    #[allow(clippy::too_many_arguments)]
    fn get_or_create_session(
        sessions_cache: &Mutex<BTreeMap<SessionKey, CachedSession>>,
        idle_timeout: Duration,
        connect_timeout: Duration,
        io_timeout: Duration,
        host_key_policy: HostKeyPolicy,
        host: &str,
        port: u16,
        username: Option<&str>,
        auth: Option<&Credential>,
    ) -> Result<Arc<Mutex<Session>>> {
        let key = Self::session_key(host, port, username, auth);
        let now = Instant::now();

        {
            let mut sessions = sessions_cache
                .lock()
                .map_err(|e| anyhow::anyhow!("SFTP session cache lock poisoned: {e}"))?;

            // Evict expired sessions.
            sessions.retain(|_, cached| now.duration_since(cached.last_used) < idle_timeout);

            if let Some(cached) = sessions.get_mut(&key) {
                cached.last_used = now;
                return Ok(Arc::clone(&cached.session));
            }
        }

        // Create new session.
        let session = Self::create_session(
            host,
            port,
            &key.user,
            auth,
            connect_timeout,
            io_timeout,
            host_key_policy,
        )?;
        let session = Arc::new(Mutex::new(session));

        let mut sessions = sessions_cache
            .lock()
            .map_err(|e| anyhow::anyhow!("SFTP session cache lock poisoned: {e}"))?;
        sessions.insert(
            key,
            CachedSession {
                session: Arc::clone(&session),
                last_used: now,
            },
        );

        Ok(session)
    }

    fn connect_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
        let addrs: Vec<_> = (host, port)
            .to_socket_addrs()
            .with_context(|| format!("resolving {host}:{port}"))?
            .collect();
        if addrs.is_empty() {
            anyhow::bail!("no socket addresses resolved for {host}:{port}");
        }
        let mut last_err = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow::anyhow!("connection failed")))
        .with_context(|| format!("connecting to {host}:{port}"))
    }

    fn verify_host_key(
        session: &Session,
        host: &str,
        port: u16,
        policy: HostKeyPolicy,
    ) -> Result<()> {
        if policy == HostKeyPolicy::InsecureAcceptAny {
            return Ok(());
        }

        let (remote_key, _key_type) = session
            .host_key()
            .ok_or_else(|| anyhow::anyhow!("SSH server {host}:{port} presented no host key"))?;
        let mut known_hosts = session
            .known_hosts()
            .context("initializing SSH known_hosts store")?;

        let mut loaded_any = false;
        if let Ok(home) = std::env::var("HOME") {
            let user_known_hosts = PathBuf::from(home).join(".ssh/known_hosts");
            if user_known_hosts.is_file() {
                known_hosts
                    .read_file(&user_known_hosts, ssh2::KnownHostFileKind::OpenSSH)
                    .with_context(|| format!("reading {}", user_known_hosts.display()))?;
                loaded_any = true;
            }
        }
        let system_known_hosts = Path::new("/etc/ssh/ssh_known_hosts");
        if system_known_hosts.is_file() {
            let _ = known_hosts.read_file(system_known_hosts, ssh2::KnownHostFileKind::OpenSSH);
            loaded_any = true;
        }
        if !loaded_any {
            anyhow::bail!(
                "SSH host key verification failed for {host}:{port}: no known_hosts file found"
            );
        }

        match known_hosts.check_port(host, port, remote_key) {
            ssh2::CheckResult::Match => Ok(()),
            ssh2::CheckResult::Mismatch => anyhow::bail!(
                "SSH host key mismatch for {host}:{port}: remote key does not match known_hosts"
            ),
            ssh2::CheckResult::NotFound => anyhow::bail!(
                "SSH host key for {host}:{port} is not present in known_hosts"
            ),
            ssh2::CheckResult::Failure => anyhow::bail!(
                "SSH host key verification failed for {host}:{port}"
            ),
        }
    }

    /// Connect, handshake, verify host key, and authenticate a new SSH session.
    fn create_session(
        host: &str,
        port: u16,
        user: &str,
        auth: Option<&Credential>,
        connect_timeout: Duration,
        io_timeout: Duration,
        host_key_policy: HostKeyPolicy,
    ) -> Result<Session> {
        let tcp = Self::connect_with_timeout(host, port, connect_timeout)?;

        let mut session = Session::new().context("creating SSH session")?;
        session.set_timeout(u32::try_from(io_timeout.as_millis()).unwrap_or(u32::MAX));
        session.set_tcp_stream(tcp);
        session.handshake().context("SSH handshake failed")?;
        Self::verify_host_key(&session, host, port, host_key_policy)?;

        let mut authenticated = false;

        match auth {
            Some(Credential::SshKey {
                key_path,
                password,
                use_agent,
            }) => {
                if *use_agent {
                    authenticated = try_agent_auth(&session, user);
                }

                if !authenticated
                    && let Some(kp) = key_path
                    && session
                        .userauth_pubkey_file(user, None, Path::new(kp), password.as_deref())
                        .is_ok()
                {
                    authenticated = true;
                }
            }
            Some(Credential::SshPassword {
                username: u,
                password,
            }) => {
                session
                    .userauth_password(u, password)
                    .context("SSH password authentication failed")?;
                authenticated = true;
            }
            _ => {
                authenticated = try_agent_auth(&session, user);
            }
        }

        // Try default key files if not yet authenticated.
        if !authenticated {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
            for key_name in &["id_ed25519", "id_rsa"] {
                let key_path = PathBuf::from(&home).join(".ssh").join(key_name);
                if key_path.exists()
                    && session
                        .userauth_pubkey_file(user, None, &key_path, None)
                        .is_ok()
                {
                    authenticated = true;
                    break;
                }
            }
        }

        if !authenticated {
            anyhow::bail!(
                "SSH authentication failed for {user}@{host}:{port}. \
                 Provide SSH credentials via auth store."
            );
        }

        Ok(session)
    }

    /// Read a remote file in chunks and write to a local file.
    fn sftp_read_to_file(
        session: &Mutex<Session>,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        let mut remote_file = sftp
            .open(Path::new(remote_path))
            .with_context(|| format!("opening {remote_path}"))?;

        if let Some(parent) = local_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating directory {}", parent.display()))?;
        }

        let mut local_file = std::fs::File::create(local_path)
            .with_context(|| format!("creating {}", local_path.display()))?;

        let mut bytes_written: u64 = 0;
        let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

        loop {
            let n = remote_file
                .read(&mut buf)
                .with_context(|| format!("reading {remote_path}"))?;
            if n == 0 {
                break;
            }
            local_file
                .write_all(&buf[..n])
                .with_context(|| format!("writing {}", local_path.display()))?;
            bytes_written += n as u64;
        }

        local_file.flush()?;
        Ok(bytes_written)
    }

    /// Read a remote file in chunks into memory.
    fn sftp_read_to_memory(session: &Mutex<Session>, path: &str) -> Result<Vec<u8>> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        let mut file = sftp
            .open(Path::new(path))
            .with_context(|| format!("opening {path}"))?;

        let mut buf = Vec::new();
        let mut chunk = vec![0u8; SFTP_CHUNK_SIZE];

        loop {
            let n = file
                .read(&mut chunk)
                .with_context(|| format!("reading {path}"))?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        Ok(buf)
    }

    /// Write data from a local file to a remote path in chunks, replacing
    /// the destination atomically.
    fn sftp_write_from_file(
        session: &Mutex<Session>,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;

        let mut local_file = std::fs::File::open(local_path)
            .with_context(|| format!("opening {}", local_path.display()))?;

        atomic::write_atomically(&sftp, remote_path, &mut local_file)
    }

    /// Write byte data to a remote path in chunks, replacing the
    /// destination atomically.
    fn sftp_write_bytes(session: &Mutex<Session>, path: &str, data: &[u8]) -> Result<()> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;

        let mut source = data;
        atomic::write_atomically(&sftp, path, &mut source)?;
        Ok(())
    }

    /// Stat a remote path, returning its size, or `None` if it does
    /// not exist (any stat error is treated as not-found).
    fn sftp_stat(session: &Mutex<Session>, path: &str) -> Result<Option<u64>> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        match sftp.stat(Path::new(path)) {
            Ok(stat) => Ok(Some(stat.size.unwrap_or(0))),
            Err(_) => Ok(None),
        }
    }

    /// Unlink a remote file.
    fn sftp_delete(session: &Mutex<Session>, path: &str) -> Result<()> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        sftp.unlink(Path::new(path))
            .with_context(|| format!("deleting {path}"))?;
        Ok(())
    }

    /// Stream a remote file in 32 KiB chunks directly into a [`TransferSink`].
    fn sftp_read_to_sink(
        session: &Mutex<Session>,
        path: &str,
        sink: &dyn TransferSink,
    ) -> Result<u64> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        let mut file = sftp
            .open(Path::new(path))
            .with_context(|| format!("opening {path}"))?;

        let mut bytes_read: u64 = 0;
        let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

        loop {
            let n = file
                .read(&mut buf)
                .with_context(|| format!("reading {path}"))?;
            if n == 0 {
                break;
            }
            sink.write(&buf[..n])?;
            bytes_read += n as u64;
        }

        sink.flush()?;
        Ok(bytes_read)
    }

    /// Read chunks from SFTP and send them through a bounded Tokio channel.
    ///
    /// Runs on a blocking thread with backpressure; stops early (without error)
    /// if the receiving end of the channel is dropped.
    fn sftp_read_to_channel(
        session: &Mutex<Session>,
        path: &str,
        tx: &tokio::sync::mpsc::Sender<Result<Bytes>>,
    ) -> Result<u64> {
        let session = session.lock().map_err(|e| anyhow::anyhow!("lock: {e}"))?;
        let sftp = session.sftp().context("opening SFTP channel")?;
        let mut file = sftp
            .open(Path::new(path))
            .with_context(|| format!("opening {path}"))?;

        let mut bytes_read: u64 = 0;
        let mut buf = vec![0u8; SFTP_CHUNK_SIZE];

        loop {
            let n = file
                .read(&mut buf)
                .with_context(|| format!("reading {path}"))?;
            if n == 0 {
                break;
            }
            bytes_read += n as u64;
            if tx.blocking_send(Ok(Bytes::copy_from_slice(&buf[..n]))).is_err() {
                break; // Receiver dropped.
            }
        }

        Ok(bytes_read)
    }
}

impl Default for SftpProtocol {
    fn default() -> Self {
        Self::new()
    }
}

/// Attempt SSH agent authentication, trying every identity the agent
/// offers. Returns `false` immediately if `SSH_AUTH_SOCK` is unset.
fn try_agent_auth(session: &Session, username: &str) -> bool {
    if std::env::var("SSH_AUTH_SOCK").is_err() {
        return false;
    }

    if let Ok(mut agent) = session.agent()
        && agent.connect().is_ok()
        && agent.list_identities().is_ok()
    {
        let identities: Vec<_> = agent.identities().unwrap_or_default();
        for identity in &identities {
            if agent.userauth(username, identity).is_ok() {
                return true;
            }
        }
    }

    false
}

#[async_trait]
impl Protocol for SftpProtocol {
    async fn execute(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let (host, port, username, remote_path) = Self::parse_url(&request.url)?;

        let session = self
            .get_session_async(&host, port, username.as_deref(), auth)
            .await?;

        if request.method == Method::Put
            && let Some(precondition) = WritePrecondition::from_headers(&request.headers)?
        {
            let data = match &request.body {
                Some(TransferBody::Bytes(data)) => data.clone(),
                Some(TransferBody::File(path)) => tokio::fs::read(path)
                    .await
                    .with_context(|| format!("reading {}", path.display()))?,
                Some(TransferBody::Stream(_)) => {
                    anyhow::bail!("stream body not supported for conditional SFTP writes");
                }
                None => Vec::new(),
            };
            return atomic::conditional_put(
                session,
                remote_path,
                data,
                precondition,
                LOCK_WAIT,
            )
            .await;
        }

        match request.method {
            Method::Get => {
                match &request.output {
                    TransferOutput::File(file_path) => {
                        let session_clone = Arc::clone(&session);
                        let rpath = remote_path.clone();
                        let lpath = file_path.clone();

                        let bytes_transferred = tokio::task::spawn_blocking(move || {
                            Self::sftp_read_to_file(&session_clone, &rpath, &lpath)
                        })
                        .await
                        .context("SFTP read task panicked")??;

                        Ok(TransferResult {
                            status: 200,
                            headers: Vec::new(),
                            bytes_transferred,
                            content_length: Some(bytes_transferred),
                            body: None,
                            hash: None,
                            resumed: false,
                        })
                    }
                    TransferOutput::Memory => {
                        let session_clone = Arc::clone(&session);
                        let path = remote_path.clone();

                        let data = tokio::task::spawn_blocking(move || {
                            Self::sftp_read_to_memory(&session_clone, &path)
                        })
                        .await
                        .context("SFTP read task panicked")??;

                        let bytes_transferred = data.len() as u64;

                        Ok(TransferResult {
                            status: 200,
                            headers: Vec::new(),
                            bytes_transferred,
                            content_length: Some(bytes_transferred),
                            body: Some(data),
                            hash: None,
                            resumed: false,
                        })
                    }
                    TransferOutput::Callback(cb) => {
                        let (tx, mut rx) =
                            tokio::sync::mpsc::channel::<Result<Bytes>>(SFTP_STREAM_CHANNEL_CAPACITY);
                        let session_clone = Arc::clone(&session);
                        let path = remote_path.clone();

                        let reader = tokio::task::spawn_blocking(move || {
                            if let Err(err) = Self::sftp_read_to_channel(&session_clone, &path, &tx) {
                                let _ = tx.blocking_send(Err(err));
                            }
                        });

                        let mut bytes_transferred: u64 = 0;
                        while let Some(chunk) = rx.recv().await {
                            let chunk = chunk?;
                            cb(&chunk)?;
                            bytes_transferred += chunk.len() as u64;
                        }
                        reader.await.context("SFTP read task panicked")?;

                        Ok(TransferResult {
                            status: 200,
                            headers: Vec::new(),
                            bytes_transferred,
                            content_length: Some(bytes_transferred),
                            body: None,
                            hash: None,
                            resumed: false,
                        })
                    }
                    TransferOutput::Sink(sink) => {
                        let session_clone = Arc::clone(&session);
                        let path = remote_path.clone();
                        let sink_clone = Arc::clone(sink);

                        let bytes_transferred = tokio::task::spawn_blocking(move || {
                            Self::sftp_read_to_sink(&session_clone, &path, sink_clone.as_ref())
                        })
                        .await
                        .context("SFTP read task panicked")??;

                        Ok(TransferResult {
                            status: 200,
                            headers: Vec::new(),
                            bytes_transferred,
                            content_length: Some(bytes_transferred),
                            body: None,
                            hash: None,
                            resumed: false,
                        })
                    }
                }
            }
            Method::Put => match &request.body {
                Some(TransferBody::File(path)) => {
                    let session_clone = Arc::clone(&session);
                    let rpath = remote_path.clone();
                    let lpath = path.clone();

                    let bytes_written = tokio::task::spawn_blocking(move || {
                        Self::sftp_write_from_file(&session_clone, &rpath, &lpath)
                    })
                    .await
                    .context("SFTP write task panicked")??;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred: bytes_written,
                        content_length: Some(bytes_written),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
                Some(TransferBody::Bytes(data)) => {
                    let data_len = data.len() as u64;
                    let data = data.clone();
                    let session_clone = Arc::clone(&session);
                    let rpath = remote_path.clone();

                    tokio::task::spawn_blocking(move || {
                        Self::sftp_write_bytes(&session_clone, &rpath, &data)
                    })
                    .await
                    .context("SFTP write task panicked")??;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred: data_len,
                        content_length: Some(data_len),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
                Some(TransferBody::Stream(_)) => {
                    anyhow::bail!("stream body not supported for SFTP; use TransferBody::File or TransferBody::Bytes");
                }
                None => {
                    let session_clone = Arc::clone(&session);
                    let rpath = remote_path.clone();

                    tokio::task::spawn_blocking(move || {
                        Self::sftp_write_bytes(&session_clone, &rpath, &[])
                    })
                    .await
                    .context("SFTP write task panicked")??;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred: 0,
                        content_length: Some(0),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
            },
            Method::Head => {
                let session_clone = Arc::clone(&session);
                let path = remote_path.clone();

                let size =
                    tokio::task::spawn_blocking(move || Self::sftp_stat(&session_clone, &path))
                        .await
                        .context("SFTP stat task panicked")??;

                match size {
                    Some(s) => Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred: 0,
                        content_length: Some(s),
                        body: None,
                        hash: None,
                        resumed: false,
                    }),
                    None => Ok(TransferResult {
                        status: 404,
                        headers: Vec::new(),
                        bytes_transferred: 0,
                        content_length: None,
                        body: None,
                        hash: None,
                        resumed: false,
                    }),
                }
            }
            Method::Delete => {
                let session_clone = Arc::clone(&session);
                let path = remote_path.clone();

                tokio::task::spawn_blocking(move || Self::sftp_delete(&session_clone, &path))
                    .await
                    .context("SFTP delete task panicked")??;

                Ok(TransferResult {
                    status: 204,
                    headers: Vec::new(),
                    bytes_transferred: 0,
                    content_length: None,
                    body: None,
                    hash: None,
                    resumed: false,
                })
            }
            Method::Post => {
                anyhow::bail!("POST is not supported by the SFTP protocol");
            }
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

        let (host, port, username, remote_path) = Self::parse_url(&request.url)?;
        let session = self
            .get_session_async(&host, port, username.as_deref(), auth)
            .await?;

        // Get file size for content_length.
        let session_stat = Arc::clone(&session);
        let stat_path = remote_path.clone();
        let size = tokio::task::spawn_blocking(move || Self::sftp_stat(&session_stat, &stat_path))
            .await
            .context("SFTP stat task panicked")??;

        let result = TransferResult {
            status: 200,
            headers: Vec::new(),
            bytes_transferred: 0,
            content_length: size,
            body: None,
            hash: None,
            resumed: false,
        };

        // Stream SFTP chunks through a bounded async channel so slow consumers
        // apply backpressure without blocking Tokio worker threads.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(SFTP_STREAM_CHANNEL_CAPACITY);
        let session_clone = Arc::clone(&session);
        let path = remote_path.clone();

        tokio::task::spawn_blocking(move || {
            if let Err(err) = Self::sftp_read_to_channel(&session_clone, &path, &tx) {
                let _ = tx.blocking_send(Err(err));
            }
        });

        let stream: ByteStream = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        }));

        Ok((result, stream))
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
    use super::*;

    #[test]
    fn test_parse_url() {
        let (host, port, user, path) =
            SftpProtocol::parse_url("sftp://user@host.example.com:2222/home/user/file.txt")
                .unwrap();
        assert_eq!(host, "host.example.com");
        assert_eq!(port, 2222);
        assert_eq!(user, Some("user".to_string()));
        assert_eq!(path, "/home/user/file.txt");
    }

    #[test]
    fn test_parse_url_defaults() {
        let (host, port, user, path) =
            SftpProtocol::parse_url("sftp://host.com/path/file.txt").unwrap();
        assert_eq!(host, "host.com");
        assert_eq!(port, 22);
        assert_eq!(user, None);
        assert_eq!(path, "/path/file.txt");
    }

    #[test]
    fn test_parse_url_ssh_scheme() {
        let (host, port, _, path) = SftpProtocol::parse_url("ssh://host.com/path").unwrap();
        assert_eq!(host, "host.com");
        assert_eq!(port, 22);
        assert_eq!(path, "/path");
    }

    #[test]
    fn test_parse_url_no_path() {
        assert!(SftpProtocol::parse_url("sftp://host.com/").is_err());
    }

    #[test]
    fn test_parse_url_redacts_credentials_in_errors() {
        let secret = "s3cr3t-password";
        for bad_url in [
            format!("sftp://alice:{secret}@host.example/"),
            format!("sftp://alice:{secret}@:badport/file.txt"),
        ] {
            let err = SftpProtocol::parse_url(&bad_url).unwrap_err();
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
        let k1 = SftpProtocol::session_key("host.example", 22, Some("alice"), None);
        let k2 = SftpProtocol::session_key("host.example", 22, Some("bob"), None);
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
            SftpProtocol::session_key("host.example", 22, Some("alice"), Some(&c1)),
            SftpProtocol::session_key("host.example", 22, Some("alice"), Some(&c2)),
        );
    }
}
