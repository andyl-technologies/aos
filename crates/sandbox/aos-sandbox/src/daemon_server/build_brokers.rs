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
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{Runtime, STATE_ROOT, daemon_socket, run_dir};
use aos_sandbox_core::nesting::effective_disclosure_domain;
use serde_json::json;
use sha2::{Digest as _, Sha256};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn write_atomic_mode(path: &Path, body: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");

    let mut last_err = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
        {
            Ok(mut f) => {
                // Enforce exact mode regardless of process umask before any bytes are exposed.
                let res = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
                    .and_then(|()| f.write_all(body))
                    .and_then(|()| {
                        drop(f);
                        fs::rename(&tmp, path)
                    });
                if let Err(err) = res {
                    let _ = fs::remove_file(&tmp);
                    return Err(err);
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to create unique temp file",
        )
    }))
}

use crate::state::LoadedSandbox;

use super::DaemonConfig;
use super::nesting::ensure_private_run_dir;

struct BrokerEntry {
    child: Child,
    socket_path: PathBuf,
    reapi_socket_path: PathBuf,
    manifest_path: PathBuf,
    network_policy_path: PathBuf,
}

fn registry() -> &'static Mutex<BTreeMap<u64, BrokerEntry>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, BrokerEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"))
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

/// Computes or loads the cached canonical NAR SHA-256 hex digest for a read-only
/// store entry so `broker-closure.json` carries real verifiable digests (never
/// `"000...0"`) without re-hashing unchanged `/nix/store` paths on every start.
fn compute_or_load_nar_sha256_hex(store_stage: &Path, name: &str) -> Option<String> {
    let cache_dir = PathBuf::from(STATE_ROOT).join(".nar-hashes");
    let cache_file = cache_dir.join(name);
    if let Ok(cached) = fs::read_to_string(&cache_file) {
        let trimmed = cached.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(trimmed.to_string());
        }
    }

    let entry_path = store_stage.join(name);
    let mut hasher = Sha256::new();
    hash_nar_path(&entry_path, &mut hasher).ok()?;
    let hex_digest = hex::encode(hasher.finalize());

    let _ = fs::create_dir_all(&cache_dir);
    let _ = write_atomic_mode(&cache_file, format!("{hex_digest}\n").as_bytes(), 0o644);
    Some(hex_digest)
}

fn hash_nar_str(h: &mut Sha256, bytes: &[u8]) {
    let len = bytes.len() as u64;
    h.update(len.to_le_bytes());
    h.update(bytes);
    let pad = (8 - (bytes.len() % 8)) % 8;
    if pad > 0 {
        h.update(&[0u8; 8][..pad]);
    }
}

fn hash_nar_path(path: &Path, h: &mut Sha256) -> std::io::Result<()> {
    hash_nar_str(h, b"nix-archive-1");
    hash_nar_node(path, h)
}

fn hash_nar_node(path: &Path, h: &mut Sha256) -> std::io::Result<()> {
    use std::io::Read as _;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let meta = fs::symlink_metadata(path)?;
    hash_nar_str(h, b"(");
    hash_nar_str(h, b"type");
    if meta.file_type().is_symlink() {
        hash_nar_str(h, b"symlink");
        hash_nar_str(h, b"target");
        let target = fs::read_link(path)?;
        hash_nar_str(h, target.as_os_str().as_bytes());
    } else if meta.is_file() {
        hash_nar_str(h, b"regular");
        if (meta.mode() & 0o111) != 0 {
            hash_nar_str(h, b"executable");
            hash_nar_str(h, b"");
        }
        hash_nar_str(h, b"contents");
        let len = meta.len();
        h.update(len.to_le_bytes());
        let mut f = fs::File::open(path)?;
        let mut buf = [0u8; 32 * 1024];
        let mut remaining = len;
        while remaining > 0 {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let take = (n as u64).min(remaining) as usize;
            h.update(&buf[..take]);
            remaining -= take as u64;
        }
        let pad = (8 - (len % 8)) % 8;
        if pad > 0 {
            h.update(&[0u8; 8][..pad as usize]);
        }
    } else if meta.is_dir() {
        hash_nar_str(h, b"directory");
        let mut children: Vec<(Vec<u8>, PathBuf)> = fs::read_dir(path)?
            .filter_map(Result::ok)
            .map(|e| (e.file_name().as_bytes().to_vec(), e.path()))
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name_bytes, child_path) in children {
            hash_nar_str(h, b"entry");
            hash_nar_str(h, b"(");
            hash_nar_str(h, b"name");
            hash_nar_str(h, &name_bytes);
            hash_nar_str(h, b"node");
            hash_nar_node(&child_path, h)?;
            hash_nar_str(h, b")");
        }
    }
    hash_nar_str(h, b")");
    Ok(())
}

fn write_closure_manifest(id: u64, init_path: &str) -> Result<PathBuf, String> {
    let store_stage = PathBuf::from(Runtime::Store.path(id));
    let init_name = Path::new(init_path).file_name();
    let mut entries = Vec::new();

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
            if let Some(nar_hash) = compute_or_load_nar_sha256_hex(&store_stage, &name) {
                entries.push(json!({
                    "path": format!("/nix/store/{name}"),
                    "narHash": format!("sha256:{nar_hash}"),
                }));
            }
        }
    }

    let manifest_path = PathBuf::from(run_dir(id)).join("broker-closure.json");
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create dir for broker-closure.json: {e}"))?;
    }
    let body = serde_json::to_vec(&json!({ "entries": entries }))
        .map_err(|e| format!("serialize broker-closure.json: {e}"))?;
    write_atomic_mode(&manifest_path, &body, 0o600)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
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
    let body = serde_json::to_vec(&sbx.spec.network.to_json())
        .map_err(|e| format!("serialize broker-network.json: {e}"))?;
    write_atomic_mode(&path, &body, 0o600).map_err(|e| format!("write {}: {e}", path.display()))?;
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

    ensure_private_run_dir(id)?;
    let bin = resolve_broker_bin(config)
        .ok_or_else(|| "aos-build-broker binary not found in helper search path".to_string())?;
    let manifest_path = write_closure_manifest(id, &policy.init)?;
    let network_policy_path = update_broker_network_policy(sbx)?;
    let socket_path = PathBuf::from(Runtime::BuildSocket.path(id));
    let reapi_socket_path = PathBuf::from(Runtime::ReapiSocket.path(id));
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    if reapi_socket_path.exists() {
        let _ = fs::remove_file(&reapi_socket_path);
    }

    let domain = effective_disclosure_domain(&sbx.spec, sbx.meta.disclosure_taint.as_deref())
        .map_err(|e| format!("compute sandbox {id} disclosure domain for build broker: {e}"))?;
    let broker_store = PathBuf::from(STATE_ROOT).join(".broker-store");
    let store_stage = Runtime::Store.path(id);
    let uid_first = host_uid(policy.uid_base, sbx.meta.slot, 0);
    let allowed_uid_range = format!("{uid_first}:{UID_SPAN}");

    let mut cmd = Command::new(&bin);
    cmd.args([
        "--socket",
        &socket_path.to_string_lossy(),
        "--reapi-listen-socket",
        &reapi_socket_path.to_string_lossy(),
        "--mode",
        "both",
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
        "--allowed-uid-range",
        &allowed_uid_range,
    ]);
    cmd.args(build_broker_optional_args(
        config,
        env_flag_enabled("AOS_NET_PROXY_ALLOW_TAINTED_EXPLICIT_CIDR"),
    ));
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket_path.exists() && reapi_socket_path.exists() {
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666));
            let _ = fs::set_permissions(&reapi_socket_path, fs::Permissions::from_mode(0o666));
            if let Ok(mut map) = registry().lock() {
                map.insert(
                    id,
                    BrokerEntry {
                        child,
                        socket_path,
                        reapi_socket_path,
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
        "timed out waiting for aos-build-broker sockets {} and {}",
        socket_path.display(),
        reapi_socket_path.display()
    ))
}

/// Stops any active per-sandbox `aos-build-broker` process for `id` and cleans
/// up `/run/aos-sandbox/<id>/build.sock`, `reapi.sock`, `broker-closure.json`,
/// and `broker-network.json`.
pub(crate) fn stop_build_broker(id: u64) {
    if let Ok(mut map) = registry().lock()
        && let Some(mut entry) = map.remove(&id)
    {
        let _ = entry.child.kill();
        let _ = entry.child.wait();
        let _ = fs::remove_file(&entry.socket_path);
        let _ = fs::remove_file(&entry.reapi_socket_path);
        let _ = fs::remove_file(&entry.manifest_path);
        let _ = fs::remove_file(&entry.network_policy_path);
        return;
    }
    let sock = PathBuf::from(Runtime::BuildSocket.path(id));
    if sock.exists() {
        let _ = fs::remove_file(sock);
    }
    let reapi_sock = PathBuf::from(Runtime::ReapiSocket.path(id));
    if reapi_sock.exists() {
        let _ = fs::remove_file(reapi_sock);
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

fn build_broker_optional_args(
    config: &DaemonConfig,
    allow_tainted_explicit_cidr: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if config.net_proxy_allow_fod_network {
        args.push("--allow-fod-network".to_string());
    }
    if allow_tainted_explicit_cidr {
        args.push("--allow-tainted-explicit-cidr".to_string());
    }
    if let Some(fetch_sock) = &config.net_proxy_fetch_socket {
        args.push("--fetch-proxy-socket".to_string());
        args.push(fetch_sock.to_string_lossy().into_owned());
    }
    if let Some(reapi_sock) = &config.terrane_reapi_socket
        && reapi_sock.exists()
    {
        args.push("--reapi-socket".to_string());
        args.push(reapi_sock.to_string_lossy().into_owned());
    }
    if let Some(wal_dir) = &config.build_broker_wal_dir {
        args.push("--wal-dir".to_string());
        args.push(wal_dir.to_string_lossy().into_owned());
    }
    for url in &config.build_broker_substituter_urls {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            args.push("--substituter-url".to_string());
            args.push(trimmed.to_string());
        }
    }
    if config.build_broker_allow_on_demand_substitute {
        args.push("--allow-on-demand-substitute".to_string());
    }
    if let Some(upload_url) = &config.build_broker_nix_upload_url {
        let trimmed = upload_url.trim();
        if !trimmed.is_empty() {
            args.push("--nix-upload-url".to_string());
            args.push(trimmed.to_string());
        }
    }
    if config.build_broker_read_only_upstream {
        args.push("--read-only-upstream".to_string());
    }
    for key in &config.build_broker_trusted_public_keys {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            args.push("--trusted-public-key".to_string());
            args.push(trimmed.to_string());
        }
    }
    args
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{build_broker_optional_args, write_atomic_mode};
    use crate::daemon_server::DaemonConfig;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn write_atomic_mode_creates_0600_file_without_leaving_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("broker-network.json");
        write_atomic_mode(&target, b"{\"dns\":false}", 0o600).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"dns\":false}");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn broker_optional_args_forward_substituter_urls_and_on_demand_flag() {
        let env = std::collections::BTreeMap::from([
            (
                "AOS_BUILD_BROKER_SUBSTITUTER_URLS",
                "https://cache.aos.example,file:///var/cache/nix",
            ),
            ("AOS_BUILD_BROKER_ALLOW_ON_DEMAND_SUBSTITUTE", "1"),
            ("AOS_BUILD_BROKER_NIX_UPLOAD_URL", "http://127.0.0.1:3001"),
            ("AOS_BUILD_BROKER_READ_ONLY_UPSTREAM", "1"),
            (
                "AOS_BUILD_BROKER_TRUSTED_PUBLIC_KEYS",
                "cache.aos.example-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=, cache.aos.example-2:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            ),
        ]);
        let config = DaemonConfig::from_env_lookup(|k| env.get(k).map(|v| (*v).to_string()));

        let args = build_broker_optional_args(&config, false);
        assert_eq!(
            args,
            vec![
                "--substituter-url",
                "https://cache.aos.example",
                "--substituter-url",
                "file:///var/cache/nix",
                "--allow-on-demand-substitute",
                "--nix-upload-url",
                "http://127.0.0.1:3001",
                "--read-only-upstream",
                "--trusted-public-key",
                "cache.aos.example-1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "--trusted-public-key",
                "cache.aos.example-2:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            ]
        );
    }
}
