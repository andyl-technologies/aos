//! SSH session caching, host-key verification, and credential authentication for SFTP.

use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ssh2::Session;

use crate::auth::Credential;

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
pub(super) struct SessionKey {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) user: String,
    pub(super) cred_fingerprint: String,
}

/// A cached session with last-used timestamp for idle eviction.
pub(super) struct CachedSession {
    pub(super) session: Arc<Mutex<Session>>,
    pub(super) last_used: Instant,
}

/// Parse an SFTP URL into `(host, port, username, path)`.
///
/// The port defaults to 22 and the username to `None` when absent.
/// Fails if the URL is malformed, has no host, or has an empty
/// (`""` or `"/"`) path.
pub(super) fn parse_url(url: &str) -> Result<(String, u16, Option<String>, String)> {
    let parsed = url::Url::parse(url)
        .with_context(|| format!("invalid SFTP URL: {}", aos_http::url::redact_url(url)))?;

    let host = parsed
        .host_str()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "SFTP URL must have host: {}",
                aos_http::url::redact_url(url)
            )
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
    let mut payload = Vec::new();
    match auth {
        None => payload.extend_from_slice(b"none"),
        Some(Credential::SshKey {
            key_path,
            password,
            use_agent,
        }) => {
            payload.extend_from_slice(b"ssh_key\0");
            if let Some(path) = key_path {
                payload.extend_from_slice(path.to_string_lossy().as_bytes());
            }
            payload.push(0);
            if let Some(pw) = password {
                payload.extend_from_slice(pw.as_bytes());
            }
            payload.push(u8::from(*use_agent));
        }
        Some(Credential::SshPassword { username, password }) => {
            payload.extend_from_slice(b"ssh_password\0");
            payload.extend_from_slice(username.as_bytes());
            payload.push(0);
            payload.extend_from_slice(password.as_bytes());
        }
        Some(_) => payload.extend_from_slice(b"other"),
    }
    let digest = aos_core::digest::sha256_hex(&payload);
    zeroize::Zeroize::zeroize(&mut payload);
    digest
}

pub(super) fn session_key(
    host: &str,
    port: u16,
    username: Option<&str>,
    auth: Option<&Credential>,
) -> SessionKey {
    SessionKey {
        host: host.to_ascii_lowercase(),
        port,
        user: resolve_user(username, auth),
        cred_fingerprint: credential_fingerprint(auth),
    }
}

/// Parameters for looking up or establishing a cached SSH session.
pub(super) struct SessionConnectParams<'a> {
    pub(super) sessions_cache: &'a Mutex<BTreeMap<SessionKey, CachedSession>>,
    pub(super) idle_timeout: Duration,
    pub(super) connect_timeout: Duration,
    pub(super) io_timeout: Duration,
    pub(super) host_key_policy: HostKeyPolicy,
    pub(super) host: &'a str,
    pub(super) port: u16,
    pub(super) username: Option<&'a str>,
    pub(super) auth: Option<&'a Credential>,
}

/// Synchronous helper executed on the blocking pool to fetch or establish
/// a cached SSH session.
pub(super) fn get_or_create_session(
    params: &SessionConnectParams<'_>,
) -> Result<Arc<Mutex<Session>>> {
    let SessionConnectParams {
        sessions_cache,
        idle_timeout,
        connect_timeout,
        io_timeout,
        host_key_policy,
        host,
        port,
        username,
        auth,
    } = *params;
    let key = session_key(host, port, username, auth);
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
    let session = create_session(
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

fn verify_host_key(session: &Session, host: &str, port: u16, policy: HostKeyPolicy) -> Result<()> {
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
        ssh2::CheckResult::NotFound => {
            anyhow::bail!("SSH host key for {host}:{port} is not present in known_hosts")
        }
        ssh2::CheckResult::Failure => {
            anyhow::bail!("SSH host key verification failed for {host}:{port}")
        }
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
    let tcp = connect_with_timeout(host, port, connect_timeout)?;

    let mut session = Session::new().context("creating SSH session")?;
    session.set_timeout(u32::try_from(io_timeout.as_millis()).unwrap_or(u32::MAX));
    session.set_tcp_stream(tcp);
    session.handshake().context("SSH handshake failed")?;
    verify_host_key(&session, host, port, host_key_policy)?;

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
