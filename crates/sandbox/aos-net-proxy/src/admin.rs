//! Live per-sandbox policy registry and host-only admin control socket
//! (`/run/aos-net-proxy/admin.sock`).
//!
//! `aos-sandboxd` pushes each sandbox's immutable identity and effective
//! network/hostname policy on `start`, updates it atomically on live
//! `allow`/`deny`, and removes it on `stop`. Revoking or narrowing a policy
//! signals the sandbox's `watch` channel so active `HTTP CONNECT` tunnels and
//! plain HTTP streams terminate immediately, and evicts pooled private-domain
//! HTTP connections from the shared [`HttpClient`].

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aos_sandbox_core::net_proxy::{HostPattern, encode_so_mark};
use aos_sandbox_core::spec::Network;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, watch};

use super::policy::{SandboxProxyPolicy, egress_class_for_domain, validate_domain};
use super::traits::{HttpClient, PeerAuthenticator, PeerIdentity, ProxyError};

/// Maximum JSON control frame size accepted on `admin.sock` (`256 KiB`).
pub const MAX_ADMIN_FRAME_BYTES: usize = 256 * 1024;

/// Default read/write timeout enforced on `admin.sock` connections (`30 s`).
pub const DEFAULT_ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct RegisteredEntry {
    policy: SandboxProxyPolicy,
    /// Generation counter incremented whenever active tunnels must be severed
    /// (on `remove` or policy narrowing via `upsert(..., revoke_active=true)`).
    revoke_tx: watch::Sender<u64>,
}

type OnRemoveHook = Box<dyn Fn(u64) + Send + Sync>;

/// Thread-safe registry mapping `sandbox_id` -> live [`SandboxProxyPolicy`]
/// plus a revocation notifier for active `CONNECT` tunnels and plain HTTP
/// requests.
#[derive(Default)]
pub struct PolicyRegistry {
    entries: RwLock<BTreeMap<u64, RegisteredEntry>>,
    http: Option<Arc<dyn HttpClient>>,
    on_remove_hooks: std::sync::Mutex<Vec<OnRemoveHook>>,
}

impl std::fmt::Debug for PolicyRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyRegistry")
            .field("has_http_client", &self.http.is_some())
            .finish_non_exhaustive()
    }
}

impl PolicyRegistry {
    /// Creates an empty [`PolicyRegistry`] without an HTTP pool eviction hook.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`PolicyRegistry`] wired to `http` so private-domain
    /// keep-alive connections are evicted immediately on policy revocation or
    /// sandbox removal.
    #[must_use]
    pub fn with_http_client(http: Arc<dyn HttpClient>) -> Self {
        Self {
            entries: RwLock::new(BTreeMap::new()),
            http: Some(http),
            on_remove_hooks: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Registers a synchronous callback invoked with `sandbox_id` whenever
    /// [`Self::remove`] deletes a sandbox entry (used by proxies to evict
    /// per-sandbox semaphore maps without unbounded growth).
    pub fn on_remove(&self, hook: impl Fn(u64) + Send + Sync + 'static) {
        if let Ok(mut hooks) = self.on_remove_hooks.lock() {
            hooks.push(Box::new(hook));
        }
    }

    /// Inserts or updates `policy`. When `revoke_active` is `true` (for example
    /// on live `aos-sandbox deny`), any active `CONNECT` tunnels and plain HTTP
    /// streams for this sandbox are immediately notified to close, and any
    /// pooled private-domain HTTP connections are evicted.
    pub async fn upsert(&self, policy: SandboxProxyPolicy, revoke_active: bool) {
        let mut domains_to_evict = Vec::new();
        {
            let mut map = self.entries.write().await;
            if let Some(existing) = map.get_mut(&policy.sandbox_id) {
                if revoke_active {
                    if existing.policy.disclosure_domain != "public" {
                        domains_to_evict.push(existing.policy.disclosure_domain.clone());
                    }
                    if policy.disclosure_domain != "public"
                        && policy.disclosure_domain != existing.policy.disclosure_domain
                    {
                        domains_to_evict.push(policy.disclosure_domain.clone());
                    }
                }
                existing.policy = policy;
                if revoke_active {
                    let next_gen = existing.revoke_tx.borrow().wrapping_add(1);
                    let _ = existing.revoke_tx.send(next_gen);
                }
            } else {
                if revoke_active && policy.disclosure_domain != "public" {
                    domains_to_evict.push(policy.disclosure_domain.clone());
                }
                let (revoke_tx, _rx) = watch::channel(0u64);
                map.insert(policy.sandbox_id, RegisteredEntry { policy, revoke_tx });
            }
        }
        self.evict_private_domains(&domains_to_evict).await;
    }

    /// Removes `sandbox_id`, signals all active tunnels and streams to close,
    /// and evicts pooled private-domain HTTP connections when applicable.
    pub async fn remove(&self, sandbox_id: u64) -> bool {
        let mut domains_to_evict = Vec::new();
        let removed = {
            let mut map = self.entries.write().await;
            if let Some(entry) = map.remove(&sandbox_id) {
                if entry.policy.disclosure_domain != "public" {
                    domains_to_evict.push(entry.policy.disclosure_domain);
                }
                let next_gen = entry.revoke_tx.borrow().wrapping_add(1);
                let _ = entry.revoke_tx.send(next_gen);
                true
            } else {
                false
            }
        };
        self.evict_private_domains(&domains_to_evict).await;
        if let Ok(hooks) = self.on_remove_hooks.lock() {
            for hook in hooks.iter() {
                hook(sandbox_id);
            }
        }
        removed
    }

    async fn evict_private_domains(&self, domains: &[String]) {
        let Some(http) = &self.http else {
            return;
        };
        for domain in domains {
            if domain != "public" {
                let class = egress_class_for_domain(domain);
                http.evict_egress_class(&class).await;
            }
        }
    }

    /// Looks up the current [`SandboxProxyPolicy`] and a live tunnel-revocation
    /// receiver (`(policy, generation, revoke_rx)`) for `sandbox_id`.
    pub async fn get(
        &self,
        sandbox_id: u64,
    ) -> Option<(SandboxProxyPolicy, u64, watch::Receiver<u64>)> {
        let map = self.entries.read().await;
        let entry = map.get(&sandbox_id)?;
        let rx = entry.revoke_tx.subscribe();
        let generation = *rx.borrow();
        Some((entry.policy.clone(), generation, rx))
    }

    /// Lists all currently registered sandbox IDs.
    pub async fn sandbox_ids(&self) -> Vec<u64> {
        self.entries.read().await.keys().copied().collect()
    }
}

/// Serializes a [`SandboxProxyPolicy`] into its canonical admin RPC JSON object.
#[must_use]
pub fn policy_to_json(policy: &SandboxProxyPolicy) -> Value {
    let hosts: Vec<Value> = policy
        .host_allowlist
        .iter()
        .map(|h| match h {
            HostPattern::Exact(v) => json!({"kind": "exact", "value": v}),
            HostPattern::Wildcard(v) => json!({"kind": "wildcard", "value": v}),
        })
        .collect();
    let mut obj = json!({
        "sandboxId": policy.sandbox_id,
        "mark": encode_so_mark(policy.sandbox_id),
        "disclosureDomain": policy.disclosure_domain,
        "network": policy.network.to_json(),
        "hostAllowlist": hosts,
        "connectAllowed": policy.connect_allowed,
        "requireSniMatch": policy.require_sni_match,
        "allowFetchNetwork": policy.allow_fetch_network,
    });
    if let Some(ip) = policy.assigned_ip
        && let Some(map) = obj.as_object_mut()
    {
        map.insert("assignedIp".to_string(), json!(ip.to_string()));
    }
    obj
}

/// Parses a [`SandboxProxyPolicy`] from an admin RPC JSON object.
///
/// # Errors
/// Returns [`ProxyError::Ipc`] or [`ProxyError::PolicyDenied`] on invalid or
/// missing required fields (including mandatory non-empty `disclosureDomain`).
pub fn policy_from_json(value: &Value) -> Result<SandboxProxyPolicy, ProxyError> {
    let sandbox_id = value
        .get("sandboxId")
        .and_then(Value::as_u64)
        .ok_or_else(|| ProxyError::Ipc {
            message: "missing integer `sandboxId`".to_string(),
        })?;
    if encode_so_mark(sandbox_id).is_none() {
        return Err(ProxyError::PolicyDenied {
            reason: format!("sandboxId {sandbox_id} exceeds 31-bit SO_MARK range"),
        });
    }
    let disclosure_domain = value
        .get("disclosureDomain")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProxyError::Ipc {
            message: "missing non-empty `disclosureDomain`".to_string(),
        })?
        .to_string();
    validate_domain(&disclosure_domain)?;

    let net_val = value.get("network").ok_or_else(|| ProxyError::Ipc {
        message: "missing `network` object".to_string(),
    })?;
    let network = Network::from_json(net_val).map_err(|err| ProxyError::Ipc {
        message: format!("invalid `network`: {err}"),
    })?;

    let mut host_allowlist = Vec::new();
    if let Some(arr) = value.get("hostAllowlist").and_then(Value::as_array) {
        for item in arr {
            let pat = if let Some(raw) = item.as_str() {
                HostPattern::parse(raw).ok_or_else(|| ProxyError::PolicyDenied {
                    reason: format!("malformed hostAllowlist entry `{raw}`"),
                })?
            } else {
                match item.get("kind").and_then(Value::as_str) {
                    Some("exact") => HostPattern::Exact(
                        item.get("value")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    ),
                    Some("wildcard") => HostPattern::Wildcard(
                        item.get("value")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    ),
                    _ => {
                        return Err(ProxyError::Ipc {
                            message: "invalid `hostAllowlist` entry".to_string(),
                        });
                    }
                }
            };
            if !pat.valid() {
                return Err(ProxyError::PolicyDenied {
                    reason: format!("malformed hostAllowlist entry `{pat:?}`"),
                });
            }
            host_allowlist.push(pat);
        }
    }

    let connect_allowed = value
        .get("connectAllowed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let require_sni_match = value
        .get("requireSniMatch")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let allow_fetch_network = value
        .get("allowFetchNetwork")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let assigned_ip = match value.get("assignedIp") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            Some(raw.parse::<Ipv4Addr>().map_err(|err| ProxyError::Ipc {
                message: format!("invalid `assignedIp` `{raw}`: {err}"),
            })?)
        }
        Some(_) => {
            return Err(ProxyError::Ipc {
                message: "invalid non-string `assignedIp`".to_string(),
            });
        }
    };

    Ok(SandboxProxyPolicy {
        sandbox_id,
        disclosure_domain,
        network,
        host_allowlist,
        connect_allowed,
        require_sni_match,
        allow_fetch_network,
        assigned_ip,
    })
}

/// Applies kernel `SO_RCVTIMEO` and `SO_SNDTIMEO` bounds on a Unix socket FD.
pub(crate) fn set_socket_timeouts(fd: BorrowedFd<'_>, read: Duration, write: Duration) {
    let rtv = duration_to_timeval(read);
    let wtv = duration_to_timeval(write);
    // SAFETY: `fd` is a live socket descriptor and `rtv`/`wtv` are initialized `timeval`s.
    unsafe {
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const rtv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const wtv).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn duration_to_timeval(dur: Duration) -> libc::timeval {
    let secs = i64::try_from(dur.as_secs()).unwrap_or(i64::MAX);
    let usecs = i64::from(dur.subsec_micros());
    libc::timeval {
        tv_sec: secs,
        tv_usec: usecs,
    }
}

/// Serves the host-only admin control socket (`/run/aos-net-proxy/admin.sock`)
/// until `shutdown_rx` becomes `true`.
///
/// # Errors
/// Returns [`ProxyError::Ipc`] if accepting connections fails fatally.
pub async fn serve_admin_socket(
    listener: UnixListener,
    registry: Arc<PolicyRegistry>,
    peer_auth: Arc<dyn PeerAuthenticator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|err| ProxyError::Ipc {
                    message: format!("accept admin socket: {err}"),
                })?;
                let reg = Arc::clone(&registry);
                let auth = Arc::clone(&peer_auth);
                tokio::spawn(async move {
                    let _ = handle_admin_conn(stream, reg, auth).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_admin_conn(
    mut stream: UnixStream,
    registry: Arc<PolicyRegistry>,
    peer_auth: Arc<dyn PeerAuthenticator>,
) -> Result<(), ProxyError> {
    set_socket_timeouts(
        stream.as_fd(),
        DEFAULT_ADMIN_IO_TIMEOUT,
        DEFAULT_ADMIN_IO_TIMEOUT,
    );

    // Only authorized host broker/daemon processes may call admin.sock — never sandboxes.
    match peer_auth.authenticate_unix(stream.as_fd()) {
        Ok(PeerIdentity::HostBroker { .. }) => {}
        Ok(PeerIdentity::Sandbox(id)) => {
            let _ = write_frame(
                &mut stream,
                &json!({"version": 1, "result": "error", "message": format!("sandbox {id} denied on admin socket")}),
            )
            .await;
            return Ok(());
        }
        Err(err) => {
            let _ = write_frame(
                &mut stream,
                &json!({"version": 1, "result": "error", "message": err.to_string()}),
            )
            .await;
            return Ok(());
        }
    }

    let req = read_frame(&mut stream).await?;
    let reply = match req.get("op").and_then(Value::as_str) {
        Some("upsert") => match req
            .get("policy")
            .ok_or_else(|| ProxyError::Ipc {
                message: "missing `policy`".to_string(),
            })
            .and_then(policy_from_json)
        {
            Ok(policy) => {
                let revoke = req
                    .get("revokeActive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let id = policy.sandbox_id;
                registry.upsert(policy, revoke).await;
                json!({"version": 1, "result": "ok", "sandboxId": id, "mark": encode_so_mark(id)})
            }
            Err(err) => json!({"version": 1, "result": "error", "message": err.to_string()}),
        },
        Some("remove") => match req.get("sandboxId").and_then(Value::as_u64) {
            Some(id) => {
                let removed = registry.remove(id).await;
                json!({"version": 1, "result": "ok", "sandboxId": id, "removed": removed})
            }
            None => json!({"version": 1, "result": "error", "message": "missing `sandboxId`"}),
        },
        Some("list") => {
            let ids = registry.sandbox_ids().await;
            json!({"version": 1, "result": "ok", "sandboxes": ids})
        }
        other => {
            json!({"version": 1, "result": "error", "message": format!("unknown admin op `{other:?}`")})
        }
    };

    write_frame(&mut stream, &reply).await
}

/// Sends one admin RPC (`upsert`, `remove`, or `list`) to `admin_socket`.
///
/// # Errors
/// Returns [`ProxyError::Ipc`] or [`ProxyError::Timeout`] if connecting,
/// framing, or the remote reply fails.
pub async fn send_admin_rpc(admin_socket: &Path, request: &Value) -> Result<Value, ProxyError> {
    let mut stream =
        tokio::time::timeout(DEFAULT_ADMIN_IO_TIMEOUT, UnixStream::connect(admin_socket))
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "admin_connect".to_string(),
            })?
            .map_err(|err| ProxyError::Ipc {
                message: format!("connect {}: {err}", admin_socket.display()),
            })?;
    set_socket_timeouts(
        stream.as_fd(),
        DEFAULT_ADMIN_IO_TIMEOUT,
        DEFAULT_ADMIN_IO_TIMEOUT,
    );
    write_frame(&mut stream, request).await?;
    read_frame(&mut stream).await
}

async fn write_frame(stream: &mut UnixStream, val: &Value) -> Result<(), ProxyError> {
    let body = serde_json::to_vec(val).map_err(|err| ProxyError::Ipc {
        message: format!("encode admin frame: {err}"),
    })?;
    if body.len() > MAX_ADMIN_FRAME_BYTES {
        return Err(ProxyError::Ipc {
            message: format!("admin frame exceeds limit ({})", body.len()),
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| ProxyError::Ipc {
        message: "admin frame length overflow".to_string(),
    })?;
    let write_fut = async {
        stream
            .write_all(&len.to_be_bytes())
            .await
            .map_err(|err| ProxyError::Ipc {
                message: format!("write admin len: {err}"),
            })?;
        stream
            .write_all(&body)
            .await
            .map_err(|err| ProxyError::Ipc {
                message: format!("write admin body: {err}"),
            })?;
        stream.flush().await.map_err(|err| ProxyError::Ipc {
            message: format!("flush admin frame: {err}"),
        })
    };
    tokio::time::timeout(DEFAULT_ADMIN_IO_TIMEOUT, write_fut)
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "admin_write".to_string(),
        })?
}

async fn read_frame(stream: &mut UnixStream) -> Result<Value, ProxyError> {
    let read_fut = async {
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|err| ProxyError::Ipc {
                message: format!("read admin len: {err}"),
            })?;
        let len = u32::from_be_bytes(hdr) as usize;
        if len > MAX_ADMIN_FRAME_BYTES {
            return Err(ProxyError::Ipc {
                message: format!("admin frame exceeds limit ({len})"),
            });
        }
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|err| ProxyError::Ipc {
                message: format!("read admin body: {err}"),
            })?;
        serde_json::from_slice(&buf).map_err(|err| ProxyError::Ipc {
            message: format!("decode admin JSON: {err}"),
        })
    };
    tokio::time::timeout(DEFAULT_ADMIN_IO_TIMEOUT, read_fut)
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "admin_read".to_string(),
        })?
}
