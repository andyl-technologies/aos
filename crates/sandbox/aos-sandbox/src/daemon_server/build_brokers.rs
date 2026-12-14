//! Per-sandbox `aos-build-broker` process supervision (`/run/aos-sandbox/<id>/build.sock`).
//!
//! When a sandbox is started with `spec.nesting.build_broker == true`, the host
//! daemon spawns an `aos-build-broker` instance bound to
//! `Runtime::BuildSocket.path(id)` and seeded with the sandbox's mounted
//! `/nix/store` closure manifest. The socket is bind-mounted into the sandbox
//! at `/run/host/build.sock` so stock guest `nix-build` / `nix-instantiate`
//! commands run with zero guest `nix-daemon` and a strictly read-only
//! `/nix/store`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{Runtime, STATE_ROOT, daemon_socket, run_dir};
use aos_sandbox_core::spec::parse_terrane_base;
use serde_json::json;

use crate::state::LoadedSandbox;

use super::DaemonConfig;

struct BrokerEntry {
    child: Child,
    socket_path: PathBuf,
    manifest_path: PathBuf,
    network_policy_path: PathBuf,
}

fn registry() -> &'static Mutex<BTreeMap<u64, BrokerEntry>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, BrokerEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn resolve_broker_bin(config: &DaemonConfig) -> Option<PathBuf> {
    for dir in std::env::split_paths(&config.helper_path) {
        let candidate = dir.join("aos-build-broker");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("aos-build-broker");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn write_closure_manifest(id: u64, init_path: &str) -> Result<PathBuf, String> {
    let store_stage = PathBuf::from(Runtime::Store.path(id));
    let init_name = Path::new(init_path).file_name();
    let mut entries = Vec::new();
    let zero_hash = "0".repeat(64);

    if let Ok(read_dir) = fs::read_dir(&store_stage) {
        let mut names: Vec<String> = read_dir
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                if init_name == Some(name.as_os_str()) {
                    return None;
                }
                let name_str = name.to_str()?;
                if name_str.starts_with('.') {
                    return None;
                }
                Some(name_str.to_string())
            })
            .collect();
        names.sort();
        names.dedup();
        for name in names {
            entries.push(json!({
                "path": format!("/nix/store/{name}"),
                "narHash": zero_hash,
            }));
        }
    }

    let manifest_path = PathBuf::from(run_dir(id)).join("broker-closure.json");
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create dir for broker-closure.json: {e}"))?;
    }
    let body = serde_json::to_vec(&json!({ "entries": entries }))
        .map_err(|e| format!("serialize broker-closure.json: {e}"))?;
    fs::write(&manifest_path, body)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
    let _ = fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600));
    Ok(manifest_path)
}

fn broker_network_policy_path(id: u64) -> PathBuf {
    PathBuf::from(run_dir(id)).join("broker-network.json")
}

/// Atomically writes `sbx.spec.network` into `/run/aos-sandbox/<id>/broker-network.json`
/// (`0o600`) so the per-sandbox `aos-build-broker` observes live `allow`/`deny` updates.
pub(crate) fn update_broker_network_policy(sbx: &LoadedSandbox) -> Result<PathBuf, String> {
    let path = broker_network_policy_path(sbx.meta.id);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create dir for broker-network.json: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec(&sbx.spec.network.to_json())
        .map_err(|e| format!("serialize broker-network.json: {e}"))?;
    fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(path)
}

/// Starts a per-sandbox `aos-build-broker` process bound to
/// `/run/aos-sandbox/<id>/build.sock` and waits until the socket is ready.
///
/// # Errors
/// Returns an error string if the `aos-build-broker` binary cannot be found,
/// fails to spawn, exits early, or does not bind `build.sock` before timeout.
pub(crate) fn start_build_broker(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
) -> Result<(), String> {
    let id = sbx.meta.id;
    stop_build_broker(id);

    let bin = resolve_broker_bin(config)
        .ok_or_else(|| "aos-build-broker binary not found in helper search path".to_string())?;
    let manifest_path = write_closure_manifest(id, &policy.init)?;
    let network_policy_path = update_broker_network_policy(sbx)?;
    let socket_path = PathBuf::from(Runtime::BuildSocket.path(id));
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir for build.sock: {e}"))?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    let domain =
        parse_terrane_base(&sbx.spec.base).map_or_else(|| "public".to_string(), |(dom, _)| dom);
    let broker_store = PathBuf::from(STATE_ROOT).join(".broker-store");
    let store_stage = Runtime::Store.path(id);

    let mut cmd = Command::new(&bin);
    cmd.args([
        "--socket",
        &socket_path.to_string_lossy(),
        "--mode",
        "nix",
        "--domain",
        &domain,
        "--sandbox-id",
        &id.to_string(),
        "--closure-manifest",
        &manifest_path.to_string_lossy(),
        "--daemon-socket",
        &daemon_socket(),
        "--base-image",
        &sbx.spec.base,
        "--broker-store",
        &broker_store.to_string_lossy(),
        "--parent-store-stage",
        &store_stage,
        "--network-policy",
        &network_policy_path.to_string_lossy(),
    ]);
    if config.net_proxy_allow_fod_network && !sbx.spec.network.is_offline() {
        cmd.arg("--allow-fod-network");
    }
    if let Some(fetch_sock) = &config.net_proxy_fetch_socket {
        cmd.args(["--fetch-proxy-socket", &fetch_sock.to_string_lossy()]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket_path.exists() {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666));
            if let Ok(mut map) = registry().lock() {
                map.insert(
                    id,
                    BrokerEntry {
                        child,
                        socket_path,
                        manifest_path,
                        network_policy_path,
                    },
                );
            }
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "aos-build-broker exited prematurely with status {status}"
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err(format!(
        "timed out waiting for aos-build-broker socket {}",
        socket_path.display()
    ))
}

/// Stops any active per-sandbox `aos-build-broker` process for `id` and cleans
/// up `/run/aos-sandbox/<id>/build.sock`, `broker-closure.json`, and `broker-network.json`.
pub(crate) fn stop_build_broker(id: u64) {
    if let Ok(mut map) = registry().lock()
        && let Some(mut entry) = map.remove(&id)
    {
        let _ = entry.child.kill();
        let _ = entry.child.wait();
        let _ = fs::remove_file(&entry.socket_path);
        let _ = fs::remove_file(&entry.manifest_path);
        let _ = fs::remove_file(&entry.network_policy_path);
        return;
    }
    let sock = PathBuf::from(Runtime::BuildSocket.path(id));
    if sock.exists() {
        let _ = fs::remove_file(sock);
    }
    let manifest = PathBuf::from(run_dir(id)).join("broker-closure.json");
    if manifest.exists() {
        let _ = fs::remove_file(manifest);
    }
    let net_pol = broker_network_policy_path(id);
    if net_pol.exists() {
        let _ = fs::remove_file(net_pol);
    }
}
