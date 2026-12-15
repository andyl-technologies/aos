//! Synchronization between `aos-sandboxd` and the shared host `aos-net-proxy`
//! daemon over `/run/aos-net-proxy/admin.sock`.
//!
//! Pushes each sandbox's immutable numeric ID, disclosure domain, and effective
//! [`Network`](aos_sandbox_core::spec::Network) policy on `start`, updates it
//! atomically on live `allow`/`deny` (with `revokeActive: true` on `deny` to
//! sever live `HTTP CONNECT` tunnels immediately), and removes it on `stop`.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use aos_sandbox_core::nesting::effective_disclosure_domain;
use aos_sandbox_core::net_proxy::encode_so_mark;
use serde_json::{Value, json};

use crate::ipc::{read_json_frame, write_json_frame};
use crate::state::LoadedSandbox;

use super::DaemonConfig;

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

/// Pushes or updates `sbx`'s live proxy policy in `aos-net-proxy`.
///
/// When `revoke_active` is `true` (on live `aos-sandbox deny`), any active
/// `HTTP CONNECT` tunnels for `sbx` are severed immediately.
///
/// # Errors
/// Returns an error string if `net_proxy_admin_socket` is configured and the
/// proxy rejects or cannot be reached.
pub(crate) fn sync_sandbox_policy(
    config: &DaemonConfig,
    sbx: &LoadedSandbox,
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

    let req = json!({
        "version": 1,
        "op": "upsert",
        "revokeActive": revoke_active,
        "policy": {
            "sandboxId": id,
            "mark": encode_so_mark(id),
            "disclosureDomain": domain,
            "network": sbx.spec.network.to_json(),
            "hostAllowlist": [],
            "connectAllowed": connect_allowed,
            "requireSniMatch": config.net_proxy_require_sni_match,
            "allowFetchNetwork": allow_fetch_network,
        }
    });
    let _ = send_admin_request(admin_sock, &req)?;
    Ok(())
}

/// Removes `id` from `aos-net-proxy`'s live policy registry (immediately
/// killing any active `CONNECT` tunnels belonging to `id`).
pub(crate) fn remove_sandbox_policy(config: &DaemonConfig, id: u64) {
    let Some(admin_sock) = &config.net_proxy_admin_socket else {
        return;
    };
    if !admin_sock.exists() {
        return;
    }
    let req = json!({
        "version": 1,
        "op": "remove",
        "sandboxId": id,
    });
    let _ = send_admin_request(admin_sock, &req);
}
