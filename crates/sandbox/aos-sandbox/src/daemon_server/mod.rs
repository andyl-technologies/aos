//! Socket-activated root daemon (`aos-sandboxd`).
//!
//! Keeps zero mutable state in memory between requests (aside from the
//! ephemeral live-session host-caller correlation table in [`exec`]). Every
//! connection reads one length-prefixed JSON frame, identifies the client via
//! `SO_PEERCRED`, opens and validates `/etc/aos/sandbox/policy.json`, and runs
//! locks -> checks -> audit -> changes -> reply in the exact order specified by
//! `Sandbox.Daemon`.
//!
//! # Submodules
//! - [`context`]: per-request [`RequestCtx`](context::RequestCtx), audit helpers, and sandbox lock/authz guards.
//! - [`helpers`]: privileged `aos-sbx-*` helper runners and store/bind sync wrappers.
//! - [`identity`]: host peer credential resolution and guest `/etc/passwd` + `/etc/group` lookup.
//! - [`config_modules`]: host-layered Nix configuration module validation and atomic persistence.
//! - [`create_fork`]: `create`, dry-run admission, seeding, and `fork`.
//! - [`activation`]: strict resource activation/teardown, secret staging, and startup recovery.
//! - [`lifecycle`]: `start`, `stop`, `repair`, `freeze`, `thaw`, `remove`, and `wait`.
//! - [`observe`]: `list`, `limits`, `status`, `stats`, `logs`, `events`, `sessions`, `access`, and `share`.
//! - [`exec`]: `exec`, `job`, `dial`, and session registry.
//! - [`storage`]: `snapshot`, `restore`, `snapshot-delete`, `snapshots`, `roots`, `attach`, `detach`, and `cache-clear`.
//! - [`exports`]: `export`, Terrane publish, `export-delete`, `export-view`, and `exports`.
//! - [`configure_net`]: `configure`, `allow`, `deny`, and `aos-sbx-net` firewall helpers.

mod activation;
mod build_brokers;
mod child_listeners;
mod config_modules;
mod configure_net;
mod context;
mod create_fork;
mod exec;
mod exports;
mod helpers;
mod identity;
mod lifecycle;
mod nesting;
mod net_proxy_sync;
mod observe;
mod storage;

use std::fs;
use std::io;
use std::os::fd::{AsFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aos_sandbox_core::authz::{Response, is_host};
use aos_sandbox_core::layout::{POLICY_PATH, RUN_ROOT, STATE_ROOT, daemon_socket};
use aos_sandbox_core::report::AuditRecord;
use aos_sandbox_core::wire::{Request, RequestKind, WireResult};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::audit::{AUDIT_JOURNAL_SOCKET, write_audit};
use crate::ipc::{
    DEFAULT_FRAME_TIMEOUT, FrameError, read_json_frame, set_frame_timeouts, write_json_frame,
};
use crate::state::load_host_policy;
use crate::sys::peer_cred;
use crate::systemd::SystemdClient;

use context::{AuditLogger, CallerOrigin, RequestCtx};
pub use identity::{
    ResolvedGuestIdentity, resolve_guest_identity_from_root, select_login_shell_argv,
};

/// Upper bound on concurrent client connections accepted on the global host
/// `daemon.sock`, preventing unbounded OS thread spawning under connection floods.
const MAX_CONCURRENT_HOST_CONNECTIONS: usize = 256;

/// Daemon runtime configuration resolved from environment or defaults.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Path to `/etc/aos/sandbox/policy.json`.
    pub policy_path: PathBuf,
    /// Path to `/run/aos-sandbox/daemon.sock`.
    pub socket_path: PathBuf,
    /// Path to the `aos-audit` journald socket.
    pub audit_socket: PathBuf,
    /// Path to `systemd-nspawn`.
    pub nspawn_bin: String,
    /// Path to `systemd-socket-proxyd`.
    pub socket_proxyd_bin: String,
    /// Fixed PATH for helper executables.
    pub helper_path: String,
    /// Optional `aos-net-proxy` host-only admin control socket (`/run/aos-net-proxy/admin.sock`).
    pub net_proxy_admin_socket: Option<PathBuf>,
    /// Optional `aos-net-proxy` host-only fetch socket (`/run/aos-net-proxy/fetch.sock`).
    pub net_proxy_fetch_socket: Option<PathBuf>,
    /// Optional TCP port on the sandbox gateway where `aos-net-proxy` listens
    /// for `SO_MARK`-authenticated `HTTP CONNECT` / plain HTTP requests.
    pub net_proxy_port: Option<u16>,
    /// Whether `HTTP CONNECT` tunneling through `aos-net-proxy` is enabled for online sandboxes.
    pub net_proxy_connect_enabled: bool,
    /// Whether `aos-net-proxy` enforces TLS `ClientHello` SNI == `CONNECT` host matching.
    pub net_proxy_require_sni_match: bool,
    /// Whether per-sandbox `aos-build-broker` instances may permit FOD upstream fetches.
    pub net_proxy_allow_fod_network: bool,
    /// Optional upstream `terraned` REAPI v2 Unix socket path forwarded to `aos-build-broker`.
    pub terrane_reapi_socket: Option<PathBuf>,
    /// Optional host directory receiving domain-partitioned Terrane WAL records from `aos-build-broker`.
    pub build_broker_wal_dir: Option<PathBuf>,
    /// Optional binary-cache substituter URLs forwarded to `aos-build-broker` via `--substituter-url`.
    pub build_broker_substituter_urls: Vec<String>,
    /// Whether per-sandbox `aos-build-broker` instances pass `--allow-on-demand-substitute`.
    pub build_broker_allow_on_demand_substitute: bool,
    /// Optional HTTP(S) Nix binary-cache upload URL forwarded to `aos-build-broker` via `--nix-upload-url`.
    pub build_broker_nix_upload_url: Option<String>,
    /// Whether per-sandbox `aos-build-broker` instances pass `--read-only-upstream`.
    pub build_broker_read_only_upstream: bool,
    /// Trusted Nix binary-cache public keys forwarded to `aos-build-broker` via `--trusted-public-key`.
    pub build_broker_trusted_public_keys: Vec<String>,
}

impl DaemonConfig {
    /// Builds configuration from environment overrides and canonical defaults.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_lookup(|name| std::env::var(name).ok())
    }

    /// Builds configuration using a caller-supplied environment lookup function
    /// (enables deterministic unit testing without mutating process globals).
    #[must_use]
    pub(crate) fn from_env_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let net_proxy_port = get("AOS_NET_PROXY_PORT")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p > 0);
        let net_proxy_admin_socket = get("AOS_NET_PROXY_ADMIN_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let net_proxy_fetch_socket = get("AOS_NET_PROXY_FETCH_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let net_proxy_connect_enabled = get("AOS_NET_PROXY_CONNECT_ENABLED")
            .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let net_proxy_require_sni_match = get("AOS_NET_PROXY_REQUIRE_SNI_MATCH")
            .map(|v| !matches!(v.as_str(), "0" | "false" | "no"))
            .unwrap_or(true);
        let net_proxy_allow_fod_network = get("AOS_NET_PROXY_ALLOW_FOD_NETWORK")
            .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        let terrane_reapi_socket = get("AOS_TERRANE_REAPI_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let build_broker_wal_dir = get("AOS_BUILD_BROKER_WAL_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let build_broker_substituter_urls = get("AOS_BUILD_BROKER_SUBSTITUTER_URLS")
            .map(|raw| {
                raw.split(|c: char| c == ',' || c.is_whitespace())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let build_broker_allow_on_demand_substitute =
            get("AOS_BUILD_BROKER_ALLOW_ON_DEMAND_SUBSTITUTE")
                .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        let build_broker_nix_upload_url = get("AOS_BUILD_BROKER_NIX_UPLOAD_URL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let build_broker_read_only_upstream = get("AOS_BUILD_BROKER_READ_ONLY_UPSTREAM")
            .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));
        let build_broker_trusted_public_keys = get("AOS_BUILD_BROKER_TRUSTED_PUBLIC_KEYS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Self {
            policy_path: PathBuf::from(
                get("AOS_SANDBOX_POLICY").unwrap_or_else(|| POLICY_PATH.to_string()),
            ),
            socket_path: PathBuf::from(get("AOS_SANDBOX_SOCKET").unwrap_or_else(daemon_socket)),
            audit_socket: PathBuf::from(
                get("AOS_SANDBOX_AUDIT_SOCKET").unwrap_or_else(|| AUDIT_JOURNAL_SOCKET.to_string()),
            ),
            nspawn_bin: get("AOS_SANDBOX_NSPAWN").unwrap_or_else(|| "systemd-nspawn".to_string()),
            socket_proxyd_bin: get("AOS_SANDBOX_SOCKET_PROXYD")
                .unwrap_or_else(|| "systemd-socket-proxyd".to_string()),
            helper_path: get("AOS_SANDBOX_HELPER_PATH")
                .or_else(|| get("PATH"))
                .unwrap_or_else(|| "/run/current-system/sw/bin".to_string()),
            net_proxy_admin_socket,
            net_proxy_fetch_socket,
            net_proxy_port,
            net_proxy_connect_enabled,
            net_proxy_require_sni_match,
            net_proxy_allow_fod_network,
            terrane_reapi_socket,
            build_broker_wal_dir,
            build_broker_substituter_urls,
            build_broker_allow_on_demand_substitute,
            build_broker_nix_upload_url,
            build_broker_read_only_upstream,
            build_broker_trusted_public_keys,
        }
    }
}

/// Starts `aos-sandboxd`: runs startup crash recovery, then serves client connections.
///
/// # Errors
/// Returns an error if listener creation or systemd connection fails.
pub async fn run_daemon(config: DaemonConfig) -> Result<(), String> {
    fs::create_dir_all(Path::new(STATE_ROOT).join("sandboxes"))
        .map_err(|e| format!("create state root: {e}"))?;
    let _ = fs::set_permissions(STATE_ROOT, fs::Permissions::from_mode(0o700));
    fs::create_dir_all(RUN_ROOT).map_err(|e| format!("create run root: {e}"))?;
    let _ = fs::set_permissions(RUN_ROOT, fs::Permissions::from_mode(0o755));

    let config = Arc::new(config);
    let systemd = Arc::new(SystemdClient::connect().await?);
    activation::recover_on_startup(&config, &systemd).await;

    let std_listener =
        acquire_listener(&config.socket_path).map_err(|e| format!("bind daemon socket: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("set listener nonblocking: {e}"))?;
    let listener = tokio::net::UnixListener::from_std(std_listener)
        .map_err(|e| format!("wrap async unix listener: {e}"))?;
    let rt_handle = tokio::runtime::Handle::current();
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_HOST_CONNECTIONS));

    loop {
        let (tokio_stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("accept client: {err}")),
        };
        let Ok(permit) = Arc::clone(&conn_limiter).try_acquire_owned() else {
            // Bounded concurrency: drop excess connections immediately instead of
            // spawning unbounded blocking OS threads.
            drop(tokio_stream);
            continue;
        };
        let std_stream = match tokio_stream.into_std() {
            Ok(s) => s,
            Err(err) => {
                eprintln!("aos-sandboxd: convert client stream: {err}");
                continue;
            }
        };
        if let Err(err) = std_stream.set_nonblocking(false) {
            eprintln!("aos-sandboxd: set client stream blocking: {err}");
            continue;
        }
        let cfg = Arc::clone(&config);
        let sys = Arc::clone(&systemd);
        let handle = rt_handle.clone();
        // Run each connection on its own blocking thread driven by the shared
        // Tokio runtime so long-lived `wait`, `logs --follow`, and `create --seed`
        // connections never head-of-line block other clients.
        std::thread::spawn(move || {
            let _permit = permit;
            if let Err(err) = handle.block_on(handle_connection(&cfg, &sys, std_stream)) {
                eprintln!("aos-sandboxd: connection error: {err}");
            }
        });
    }
}

fn acquire_listener(socket_path: &Path) -> io::Result<UnixListener> {
    // Check systemd socket activation (`LISTEN_FDS`).
    if let Ok(fds_str) = std::env::var("LISTEN_FDS")
        && fds_str.trim().parse::<u32>().ok() == Some(1)
    {
        // SAFETY: Systemd passed listening socket on FD 3 (`SD_LISTEN_FDS_START`).
        return Ok(unsafe { UnixListener::from_raw_fd(3) });
    }

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

async fn handle_connection(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    mut stream: UnixStream,
) -> Result<(), String> {
    let _ = set_frame_timeouts(&stream, DEFAULT_FRAME_TIMEOUT);
    let cred = peer_cred(stream.as_fd()).map_err(|e| format!("SO_PEERCRED: {e}"))?;
    let raw_req = match read_json_frame(&mut stream) {
        Ok(val) => val,
        Err(FrameError::TooLarge(_)) | Err(FrameError::Eof) => return Ok(()),
        Err(_) => {
            let audit = AuditRecord {
                verb: "invalid".to_string(),
                sandbox: None,
                peer_uid: cred.uid,
                peer_pid: cred.pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            };
            let reply = if write_audit(&config.audit_socket, &audit).is_err() {
                json!({"version": 1, "result": "unavailable"})
            } else {
                json!({"version": 1, "result": "invalid"})
            };
            let _ = write_json_frame(&mut stream, &reply);
            return Ok(());
        }
    };

    let policy = match load_host_policy(Some(&config.policy_path)) {
        Ok(pol) => pol,
        Err(err) => {
            let _ = write_json_frame(
                &mut stream,
                &json!({"version": 1, "result": "unavailable", "message": err.to_string()}),
            );
            return Ok(());
        }
    };

    let (peer_home, peer) = identity::resolve_host_peer(cred);
    let request = match Request::from_json(&raw_req) {
        Ok(req) => req,
        Err(_) => {
            let audit = AuditRecord {
                verb: "invalid".to_string(),
                sandbox: None,
                peer_uid: cred.uid,
                peer_pid: cred.pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            };
            let reply = if write_audit(&config.audit_socket, &audit).is_err() {
                json!({"version": 1, "result": "unavailable"})
            } else {
                json!({"version": 1, "result": "invalid"})
            };
            let _ = write_json_frame(&mut stream, &reply);
            return Ok(());
        }
    };

    let authz_pol = policy.authz_policy();
    // Global host-peer gate: sandbox UIDs are always denied before any state inspection.
    if !is_host(&authz_pol, &peer) {
        let audit = AuditLogger::new(&config.audit_socket);
        let reply = audit.audit_and_reply(
            AuditRecord {
                verb: request.verb().to_string(),
                sandbox: target_sandbox_id(&request),
                peer_uid: cred.uid,
                peer_pid: cred.pid,
                result: WireResult::Decided(Response::Denied),
                created: None,
                detail: None,
            },
            json!({"version": 1, "result": "denied"}),
        );
        let _ = write_json_frame(&mut stream, &reply);
        return Ok(());
    }

    let ctx = RequestCtx::new(config, &policy, cred, peer, peer_home, systemd, &raw_req);
    dispatch_request(&ctx, request, &mut stream).await
}

/// Handles one RPC connection arriving on a per-sandbox attenuated socket
/// (`/run/aos-sandbox/<parent_id>/child.sock`, bind-mounted at `/run/host/sandbox.sock`
/// inside `parent_id`).
///
/// Enforces:
/// - `SO_PEERCRED` UID lies strictly inside `parent_id`'s shifted userns slot
///   range (`[host_uid(uid_base, slot, 0), +65536)`), rejecting host root and
///   all other users/slots.
/// - Caller identity is bound unforgeably to `parent_id` (never guest claims).
/// - Strict positive verb allowlist ([`nesting::sandbox_verb_allowed`]).
/// - Targeted operations are restricted strictly to `subtree_descendants(parent_id)`
///   (and re-verified under `host_lock()` in every mutating handler).
/// - `Create` forces `child.spec.nesting.parent = Some(parent_id)` and clears
///   `grants`; full ancestor-chain attenuation runs under `host_lock()` in every
///   mutating handler (`create`, `fork`, `configure`, `attach`, `allow`, `roots`).
pub(crate) async fn handle_connection_from_sandbox(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    parent_id: u64,
    mut stream: UnixStream,
) -> Result<(), String> {
    use aos_sandbox_core::nesting::is_strict_ancestor;

    use crate::state::{list_sandboxes, load_sandbox};
    use crate::sys::lookup_user;

    let _ = set_frame_timeouts(&stream, DEFAULT_FRAME_TIMEOUT);
    let cred = peer_cred(stream.as_fd()).map_err(|e| format!("SO_PEERCRED: {e}"))?;
    let raw_req = match read_json_frame(&mut stream) {
        Ok(val) => val,
        Err(FrameError::TooLarge(_)) | Err(FrameError::Eof) => return Ok(()),
        Err(_) => {
            let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "invalid"}));
            return Ok(());
        }
    };
    let policy = match load_host_policy(Some(&config.policy_path)) {
        Ok(pol) => pol,
        Err(err) => {
            let _ = write_json_frame(
                &mut stream,
                &json!({"version": 1, "result": "unavailable", "message": err.to_string()}),
            );
            return Ok(());
        }
    };
    let Some(parent) = load_sandbox(parent_id).ok().flatten() else {
        let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "denied"}));
        return Ok(());
    };
    if !nesting::peer_uid_in_sandbox_slot(cred.uid, policy.uid_base, parent.meta.slot) {
        let audit = AuditLogger::new(&config.audit_socket);
        let reply = audit.audit_and_reply(
            AuditRecord {
                verb: "child-connect".to_string(),
                sandbox: Some(parent_id),
                peer_uid: cred.uid,
                peer_pid: cred.pid,
                result: WireResult::Decided(Response::Denied),
                created: None,
                detail: Some("peer-uid-outside-sandbox-slot".to_string()),
            },
            json!({"version": 1, "result": "denied"}),
        );
        let _ = write_json_frame(&mut stream, &reply);
        return Ok(());
    }
    if parent.spec.nesting.max_depth == 0 {
        let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "denied"}));
        return Ok(());
    }

    let request = match Request::from_json(&raw_req) {
        Ok(req) => req,
        Err(_) => {
            let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "invalid"}));
            return Ok(());
        }
    };

    let (owner_home, _gid, owner_groups) = lookup_user(parent.meta.owner)
        .unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = aos_sandbox_core::authz::Peer {
        uid: parent.meta.owner,
        groups: owner_groups,
    };
    let ctx = RequestCtx::with_origin(
        config,
        &policy,
        cred,
        owner_peer,
        owner_home,
        systemd,
        &raw_req,
        CallerOrigin::Sandbox { parent_id },
    );

    if !nesting::sandbox_verb_allowed(&request, &raw_req) {
        ctx.send_simple_audited(
            &mut stream,
            request.verb(),
            target_sandbox_id(&request),
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    let parents = nesting::parent_map(&all);

    // Enforce strict subtree isolation on every targeted request (re-checked
    // under `host_lock()` inside every mutating handler).
    if let Some(target_id) = target_sandbox_id(&request)
        && !is_strict_ancestor(&parents, parent_id, target_id)
    {
        ctx.send_simple_audited(
            &mut stream,
            request.verb(),
            Some(target_id),
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    let request = match request {
        Request::Create {
            mut spec,
            mut grants,
            seed,
        } => {
            // Pin parentage unforgeably to `parent_id` and strip initial grants;
            // full ancestor-chain attenuation runs under `host_lock()` in `handle_create`.
            spec.nesting.parent = Some(parent_id);
            grants.clear();
            Request::Create { spec, grants, seed }
        }
        other => other,
    };

    dispatch_request(&ctx, request, &mut stream).await
}

async fn dispatch_request(
    ctx: &RequestCtx<'_>,
    request: Request,
    stream: &mut UnixStream,
) -> Result<(), String> {
    match request {
        Request::List => observe::handle_list(ctx, stream).await?,
        Request::Limits => observe::handle_limits(ctx, stream),
        Request::Create { spec, grants, seed } => {
            create_fork::handle_create(ctx, spec, grants, seed, stream)?;
        }
        Request::Fork { id, name, .. } => create_fork::handle_fork(ctx, id, name, stream).await?,
        Request::Start { id, .. } => lifecycle::handle_start(ctx, id, stream).await?,
        Request::Stop(id) => lifecycle::handle_stop(ctx, id, stream).await?,
        Request::Repair(id) => lifecycle::handle_repair(ctx, id, stream).await?,
        Request::Freeze(id) => lifecycle::handle_freeze(ctx, id, stream).await?,
        Request::Thaw(id) => lifecycle::handle_thaw(ctx, id, stream).await?,
        Request::Remove(id) => lifecycle::handle_remove(ctx, id, stream).await?,
        Request::Status(id) => observe::handle_status(ctx, id, stream).await?,
        Request::Stats(id) => observe::handle_stats(ctx, id, stream).await?,
        Request::Access(id) => observe::handle_access(ctx, id, stream).await?,
        Request::Sessions(id) => observe::handle_sessions(ctx, id, stream).await?,
        Request::Wait(id) => lifecycle::handle_wait(ctx, id, stream).await?,
        Request::Snapshots(id) => storage::handle_snapshots(ctx, id, stream).await?,
        Request::Exports(id) => exports::handle_exports(ctx, id, stream).await?,
        Request::Exec { id, command } => exec::handle_exec(ctx, id, command, stream).await?,
        Request::Job { id, job, action } => exec::handle_job(ctx, id, job, action, stream).await?,
        Request::Dial { id, port } => exec::handle_dial(ctx, id, port, stream).await?,
        Request::Logs(id) => observe::handle_logs(ctx, id, stream).await?,
        Request::Events(id) => observe::handle_events(ctx, id, stream).await?,
        Request::Snapshot { id, name } => storage::handle_snapshot(ctx, id, name, stream).await?,
        Request::SnapshotPublish { id, name } => {
            storage::handle_snapshot_publish(ctx, id, name, stream).await?;
        }
        Request::Restore { id, name } => storage::handle_restore(ctx, id, name, stream).await?,
        Request::SnapshotDelete { id, name } => {
            storage::handle_snapshot_delete(ctx, id, name, stream).await?;
        }
        Request::CacheClear(id) => storage::handle_cache_clear(ctx, id, stream).await?,
        Request::Share { id, grants } => observe::handle_share(ctx, id, grants, stream).await?,
        Request::Configure { id, spec } => {
            configure_net::handle_configure(ctx, id, spec, stream).await?;
        }
        Request::ConfigSync(id) => {
            configure_net::handle_config_sync(ctx, id, stream).await?;
        }
        Request::Roots { id, add, remove } => {
            storage::handle_roots(ctx, id, add, remove, stream).await?;
        }
        Request::Attach {
            id,
            attachment,
            replace,
        } => storage::handle_attach(ctx, id, attachment, replace, stream).await?,
        Request::Detach { id, name } => storage::handle_detach(ctx, id, name, stream).await?,
        Request::Export { id, name, subpath } => {
            exports::handle_export(ctx, id, name, subpath, stream).await?;
        }
        Request::ExportDelete { id, name } => {
            exports::handle_export_delete(ctx, id, name, stream).await?;
        }
        Request::ExportView { id, name } => {
            exports::handle_export_view(ctx, id, name, stream).await?;
        }
        Request::Allow { id, rule } => configure_net::handle_allow(ctx, id, rule, stream).await?,
        Request::Deny { id, rule } => configure_net::handle_deny(ctx, id, rule, stream).await?,
    }

    Ok(())
}

fn target_sandbox_id(req: &Request) -> Option<u64> {
    match req.kind() {
        RequestKind::Operate(id, _) | RequestKind::Share(id) => Some(id),
        RequestKind::Global | RequestKind::Create => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_unit_sandbox_id_extracts_numeric_prefix() {
        assert_eq!(
            activation::parse_unit_sandbox_id("aos-sandbox-42.service"),
            Some(42)
        );
        assert_eq!(
            activation::parse_unit_sandbox_id("aos-sandbox-7-pub-0.socket"),
            Some(7)
        );
        assert_eq!(
            activation::parse_unit_sandbox_id("other-unit.service"),
            None
        );
    }

    #[test]
    fn parse_config_modules_accepts_valid_and_rejects_invalid() {
        assert_eq!(config_modules::parse_config_modules(None).unwrap(), None);

        let valid = json!([
            {"name": "00-host-net.nix", "content": "{ }"},
            {"name": "00-host-user.nix", "content": "{ }"}
        ]);
        let parsed = config_modules::parse_config_modules(Some(&valid))
            .unwrap()
            .unwrap();
        assert_eq!(parsed.len(), 2);

        let bad_name = json!([{"name": "evil.nix", "content": "{ }"}]);
        assert!(config_modules::parse_config_modules(Some(&bad_name)).is_err());

        let dup = json!([
            {"name": "00-host-a.nix", "content": "{}"},
            {"name": "00-host-a.nix", "content": "{}"}
        ]);
        assert!(config_modules::parse_config_modules(Some(&dup)).is_err());
    }

    #[test]
    fn extract_supplied_secrets_decodes_base64_entries() {
        let req = json!({
            "secrets": {
                "api_key": "aGVsbG8=",
                "ignored": "!!!not-base64!!!"
            }
        });
        let map = activation::extract_supplied_secrets(&req);
        assert_eq!(
            map.get("api_key").map(Vec::as_slice),
            Some(b"hello".as_slice())
        );
        assert!(!map.contains_key("ignored"));
    }

    #[test]
    fn target_sandbox_id_matches_request_kind() {
        assert_eq!(target_sandbox_id(&Request::List), None);
        assert_eq!(target_sandbox_id(&Request::Status(9)), Some(9));
        assert_eq!(
            target_sandbox_id(&Request::Share {
                id: 12,
                grants: Vec::new()
            }),
            Some(12)
        );
    }
}
