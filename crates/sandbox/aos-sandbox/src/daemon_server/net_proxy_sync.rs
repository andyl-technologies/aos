//! Synchronization between `aos-sandboxd` and the shared host `aos-net-proxy`
//! daemon over `/run/aos-net-proxy/admin.sock`.
//!
//! Pushes each sandbox's immutable numeric ID, assigned IPv4 address,
//! disclosure domain, and effective [`Network`](aos_sandbox_core::spec::Network)
//! policy on `start`, updates it atomically on live `allow`/`deny` (with
//! `revokeActive: true` on `deny` to sever live `HTTP CONNECT` tunnels and
//! plain HTTP streams immediately), and removes it on `stop` (with retry and
//! structured error logging).

use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::Duration;

use aos_sandbox_core::nesting::effective_disclosure_domain;
use aos_sandbox_core::net_proxy::{HostPattern, encode_so_mark};
use serde_json::{Value, json};

use crate::ipc::{read_json_frame, write_json_frame};
use crate::state::{LoadedSandbox, load_host_policy};

use super::DaemonConfig;

const REMOVE_RETRY_BACKOFF: Duration = Duration::from_millis(100);

fn send_admin_request(socket: &Path, request: &Value) -> Result<Value, String> {
    let mut stream = UnixStream::connect(socket)
        .map_err(|e| format!("connect aos-net-proxy admin {}: {e}", socket.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    write_json_frame(&mut stream, request)
        .map_err(|e| format!("write aos-net-proxy admin frame: {e}"))?;
    let reply =
        read_json_frame(&mut stream).map_err(|e| format!("read aos-net-proxy admin reply: {e}"))?;
    if reply.get("result").and_then(Value::as_str) != Some("ok") {
        let msg = reply
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(format!("aos-net-proxy admin rejected request: {msg}"));
    }
    Ok(reply)
}

/// Pushes or updates `sbx`'s live proxy policy in `aos-net-proxy`, resolving
/// the sandbox's assigned IPv4 address from `config.policy_path`.
///
/// When `revoke_active` is `true` (on live `aos-sandbox deny`), any active
/// `HTTP CONNECT` tunnels and plain HTTP streams for `sbx` are severed
/// immediately.
///
/// # Errors
/// Returns an error string if `net_proxy_admin_socket` is configured and the
/// proxy rejects or cannot be reached.
pub(crate) fn sync_sandbox_policy(
    config: &DaemonConfig,
    sbx: &LoadedSandbox,
    revoke_active: bool,
) -> Result<(), String> {
    let assigned_ip = load_host_policy(Some(&config.policy_path))
        .ok()
        .and_then(|pol| u32::try_from(sbx.meta.slot).ok().map(|s| pol.address(s)))
        .map(Ipv4Addr::from);
    sync_sandbox_policy_with_ip(config, sbx, assigned_ip, revoke_active)
}

/// Pushes or updates `sbx`'s live proxy policy in `aos-net-proxy` with an
/// explicit `assigned_ip` verified against TCP peer addresses by `ConnectProxy`.
///
/// # Errors
/// Returns an error string if `net_proxy_admin_socket` is configured and the
/// proxy rejects or cannot be reached.
pub(crate) fn sync_sandbox_policy_with_ip(
    config: &DaemonConfig,
    sbx: &LoadedSandbox,
    assigned_ip: Option<Ipv4Addr>,
    revoke_active: bool,
) -> Result<(), String> {
    let Some(admin_sock) = &config.net_proxy_admin_socket else {
        return Ok(());
    };
    if !admin_sock.exists() && config.net_proxy_port.is_none() {
        return Ok(());
    }
    let id = sbx.meta.id;
    let domain = effective_disclosure_domain(&sbx.spec, sbx.meta.disclosure_taint.as_deref())
        .map_err(|e| format!("compute sandbox {id} disclosure domain: {e}"))?;
    let is_online = !sbx.spec.network.is_offline();
    let connect_allowed = config.net_proxy_connect_enabled && is_online;
    let allow_fetch_network = config.net_proxy_allow_fod_network && is_online;

    let host_allowlist: Vec<Value> = sbx
        .spec
        .network
        .host_allowlist
        .iter()
        .map(|raw| {
            let pat = HostPattern::parse(raw)
                .ok_or_else(|| format!("sandbox {id} invalid hostAllowlist pattern `{raw}`"))?;
            Ok(match pat {
                HostPattern::Exact(v) => json!({"kind": "exact", "value": v}),
                HostPattern::Wildcard(v) => json!({"kind": "wildcard", "value": v}),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let mut policy_obj = json!({
        "sandboxId": id,
        "mark": encode_so_mark(id),
        "disclosureDomain": domain,
        "network": sbx.spec.network.to_json(),
        "hostAllowlist": host_allowlist,
        "connectAllowed": connect_allowed,
        "requireSniMatch": config.net_proxy_require_sni_match,
        "allowFetchNetwork": allow_fetch_network,
    });
    if let Some(ip) = assigned_ip
        && let Some(map) = policy_obj.as_object_mut()
    {
        map.insert("assignedIp".to_string(), json!(ip.to_string()));
    }

    let req = json!({
        "version": 1,
        "op": "upsert",
        "revokeActive": revoke_active,
        "policy": policy_obj,
    });
    let _ = send_admin_request(admin_sock, &req)?;
    Ok(())
}

/// Removes `id` from `aos-net-proxy`'s live policy registry (immediately
/// killing any active `CONNECT` tunnels and plain HTTP streams belonging to
/// `id`), retrying once on transient failure and logging any error instead of
/// silently discarding it.
pub(crate) fn remove_sandbox_policy(config: &DaemonConfig, id: u64) {
    let Some(admin_sock) = &config.net_proxy_admin_socket else {
        return;
    };
    if !admin_sock.exists() {
        if config.net_proxy_port.is_some() {
            eprintln!(
                "aos-sandboxd: cannot revoke aos-net-proxy policy for sandbox {id}: {} does not exist",
                admin_sock.display()
            );
        }
        return;
    }
    let req = json!({
        "version": 1,
        "op": "remove",
        "sandboxId": id,
    });
    if let Err(first_err) = send_admin_request(admin_sock, &req) {
        eprintln!(
            "aos-sandboxd: aos-net-proxy policy removal failed for sandbox {id} (retrying once): {first_err}"
        );
        thread::sleep(REMOVE_RETRY_BACKOFF);
        if let Err(retry_err) = send_admin_request(admin_sock, &req) {
            eprintln!(
                "aos-sandboxd: aos-net-proxy policy removal retry failed for sandbox {id}: {retry_err}"
            );
        }
    }
}
