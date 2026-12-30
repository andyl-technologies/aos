//! Per-sandbox `aos-build-broker` process supervision (`/run/aos-sandbox/<id>/build.sock`).
//!
//! When a sandbox is started with `spec.nesting.build_broker == true`, the host
//! daemon spawns an `aos-build-broker` instance bound to
//! `Runtime::BuildSocket.path(id)` and seeded with the sandbox's mounted
//! `/nix/store` closure manifest. The socket is bind-mounted into the sandbox
//! at `/run/host/build.sock` so stock guest `nix-build` / `nix-instantiate`
//! commands run with zero guest `nix-daemon` and a strictly read-only
//! `/nix/store`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aos_sandbox_core::alloc::{UID_SPAN, host_uid};
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{Runtime, STATE_ROOT, daemon_socket, run_dir};
use aos_sandbox_core::nesting::effective_disclosure_domain;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::sys::FileLock;

/// Default maximum number of cached NAR SHA-256 digest files retained under
/// `/var/lib/aos-sandbox/.nar-hashes`.
pub(crate) const DEFAULT_NAR_HASH_CACHE_MAX_ENTRIES: usize = 16_384;

const NAR_HASH_CACHE_LOCK_FILE: &str = ".cache.lock";
const HOST_NIX_STORE_DIR: &str = "/nix/store";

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

fn valid_nar_cache_entry_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Evicts the oldest `.nar-hashes` entries under `cache_dir` until at most
/// `max_entries` regular cache files remain. Caller must hold
/// `NAR_HASH_CACHE_LOCK_FILE` exclusively.
fn evict_nar_hash_cache_locked(
    cache_dir: &Path,
    max_entries: usize,
    protected_name: Option<&str>,
) -> usize {
    let Ok(read_dir) = fs::read_dir(cache_dir) else {
        return 0;
    };

    let mut entries: Vec<(SystemTime, String, PathBuf)> = Vec::new();
    for item in read_dir.flatten() {
        let name_os = item.file_name();
        let Some(name_str) = name_os.to_str() else {
            continue;
        };
        if !valid_nar_cache_entry_name(name_str) {
            continue;
        }
        let path = item.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        entries.push((mtime, name_str.to_string(), path));
    }

    if entries.len() <= max_entries {
        return 0;
    }

    // Oldest-first ordering with deterministic tie-breaking on entry name.
    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut excess = entries.len() - max_entries;
    let mut removed = 0usize;
    for (_, name, path) in entries {
        if excess == 0 {
            break;
        }
        if max_entries > 0 && protected_name == Some(name.as_str()) {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            excess -= 1;
            removed += 1;
        }
    }
    removed
}

/// Collects all store basenames currently present across every domain
/// subdirectory of `broker_store_dir` (`.broker-store/<domain-slug>/<name>`).
fn collect_broker_store_entry_names(broker_store_dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(domains) = fs::read_dir(broker_store_dir) else {
        return names;
    };
    for domain_entry in domains.flatten() {
        let domain_path = domain_entry.path();
        if !domain_path.is_dir() {
            continue;
        }
        let Ok(items) = fs::read_dir(&domain_path) else {
            continue;
        };
        for item in items.flatten() {
            if let Some(name) = item.file_name().to_str()
                && valid_nar_cache_entry_name(name)
            {
                names.insert(name.to_string());
            }
        }
    }
    names
}

/// Prunes stale `.nar-hashes` entries that no longer exist in `host_store_dir`
/// or `broker_store_dir`, cleans up stray `.tmp` files, and enforces the
/// `max_entries` cap with oldest-first eviction under an exclusive `flock`.
pub(crate) fn prune_nar_hash_cache(
    cache_dir: &Path,
    host_store_dir: &Path,
    broker_store_dir: &Path,
    max_entries: usize,
) -> usize {
    if !cache_dir.is_dir() {
        return 0;
    }
    let Ok(_lock) = FileLock::lock_exclusive(&cache_dir.join(NAR_HASH_CACHE_LOCK_FILE)) else {
        return 0;
    };

    let host_store_present = host_store_dir.is_dir();
    let broker_names = collect_broker_store_entry_names(broker_store_dir);
    let mut removed = 0usize;

    if let Ok(read_dir) = fs::read_dir(cache_dir) {
        for item in read_dir.flatten() {
            let name_os = item.file_name();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if name_str == NAR_HASH_CACHE_LOCK_FILE {
                continue;
            }
            let path = item.path();
            if name_str.starts_with('.') && name_str.ends_with(".tmp") {
                let _ = fs::remove_file(&path);
                continue;
            }
            if !valid_nar_cache_entry_name(name_str) {
                continue;
            }
            if host_store_present
                && fs::symlink_metadata(host_store_dir.join(name_str)).is_err()
                && !broker_names.contains(name_str)
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }

    removed += evict_nar_hash_cache_locked(cache_dir, max_entries, None);
    removed
}

/// Prunes stale and excess `.nar-hashes` entries under `STATE_ROOT` during
/// daemon startup recovery.
pub(crate) fn prune_nar_hash_cache_on_startup() {
    let cache_dir = PathBuf::from(STATE_ROOT).join(".nar-hashes");
    let broker_store_dir = PathBuf::from(STATE_ROOT).join(".broker-store");
    let _ = prune_nar_hash_cache(
        &cache_dir,
        Path::new(HOST_NIX_STORE_DIR),
        &broker_store_dir,
        DEFAULT_NAR_HASH_CACHE_MAX_ENTRIES,
    );
}

fn compute_or_load_nar_sha256_hex_in(
    cache_dir: &Path,
    store_stage: &Path,
    name: &str,
    max_entries: usize,
) -> Option<String> {
    if !valid_nar_cache_entry_name(name) {
        return None;
    }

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

    if max_entries > 0 && fs::create_dir_all(cache_dir).is_ok() {
        let _ = fs::set_permissions(cache_dir, fs::Permissions::from_mode(0o700));
        if let Ok(_lock) = FileLock::lock_exclusive(&cache_dir.join(NAR_HASH_CACHE_LOCK_FILE)) {
            let _ = write_atomic_mode(&cache_file, format!("{hex_digest}\n").as_bytes(), 0o644);
            let _ = evict_nar_hash_cache_locked(cache_dir, max_entries, Some(name));
        }
    }
    Some(hex_digest)
}

/// Computes or loads the cached canonical NAR SHA-256 hex digest for a read-only
/// store entry so `broker-closure.json` carries real verifiable digests (never
/// `"000...0"`) without re-hashing unchanged `/nix/store` paths on every start.
fn compute_or_load_nar_sha256_hex(store_stage: &Path, name: &str) -> Option<String> {
    let cache_dir = PathBuf::from(STATE_ROOT).join(".nar-hashes");
    compute_or_load_nar_sha256_hex_in(
        &cache_dir,
        store_stage,
        name,
        DEFAULT_NAR_HASH_CACHE_MAX_ENTRIES,
    )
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
    use super::{
        NAR_HASH_CACHE_LOCK_FILE, build_broker_optional_args, compute_or_load_nar_sha256_hex_in,
        prune_nar_hash_cache, write_atomic_mode,
    };
    use crate::daemon_server::DaemonConfig;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, UNIX_EPOCH};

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

    #[test]
    fn nar_hash_cache_enforces_max_entries_with_oldest_first_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join(".nar-hashes");
        let store_stage = dir.path().join("store");
        fs::create_dir_all(&store_stage).unwrap();

        for (idx, name) in ["aaa-first", "bbb-second", "ccc-third"].iter().enumerate() {
            fs::write(store_stage.join(name), format!("payload-{idx}")).unwrap();
        }

        let h1 = compute_or_load_nar_sha256_hex_in(&cache_dir, &store_stage, "aaa-first", 2)
            .expect("hash first");
        // Set explicit ascending mtimes so oldest-first order is deterministic regardless
        // of filesystem timestamp granularity.
        OpenOptions::new()
            .write(true)
            .open(cache_dir.join("aaa-first"))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(100))
            .unwrap();

        let h2 = compute_or_load_nar_sha256_hex_in(&cache_dir, &store_stage, "bbb-second", 2)
            .expect("hash second");
        OpenOptions::new()
            .write(true)
            .open(cache_dir.join("bbb-second"))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(200))
            .unwrap();

        assert!(cache_dir.join("aaa-first").exists());
        assert!(cache_dir.join("bbb-second").exists());
        assert!(cache_dir.join(NAR_HASH_CACHE_LOCK_FILE).exists());

        // Inserting a third entry with max_entries = 2 must evict the oldest entry ("aaa-first").
        let h3 = compute_or_load_nar_sha256_hex_in(&cache_dir, &store_stage, "ccc-third", 2)
            .expect("hash third");
        assert_eq!(h1.len(), 64);
        assert_eq!(h2.len(), 64);
        assert_eq!(h3.len(), 64);
        assert!(!cache_dir.join("aaa-first").exists());
        assert!(cache_dir.join("bbb-second").exists());
        assert!(cache_dir.join("ccc-third").exists());

        // Cache hit returns the exact persisted digest without recomputing.
        let cached_h2 =
            compute_or_load_nar_sha256_hex_in(&cache_dir, &store_stage, "bbb-second", 2)
                .expect("cached hit");
        assert_eq!(cached_h2, h2);
    }

    #[test]
    fn prune_nar_hash_cache_removes_stale_and_excess_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join(".nar-hashes");
        let host_store = dir.path().join("nix-store");
        let broker_store = dir.path().join(".broker-store");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&host_store).unwrap();
        fs::create_dir_all(broker_store.join("public")).unwrap();

        let digest = format!("{}\n", "a".repeat(64));
        fs::write(host_store.join("live-host-1"), b"h1").unwrap();
        fs::write(host_store.join("live-host-2"), b"h2").unwrap();
        fs::write(broker_store.join("public/live-broker-1"), b"b1").unwrap();

        for (name, secs) in [
            ("stale-missing", 50u64),
            ("live-host-1", 100),
            ("live-broker-1", 200),
            ("live-host-2", 300),
        ] {
            let p = cache_dir.join(name);
            fs::write(&p, &digest).unwrap();
            OpenOptions::new()
                .write(true)
                .open(&p)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
        }
        // Orphaned temp file left by a crashed writer.
        fs::write(cache_dir.join(".live-host-1.123.1.tmp"), b"partial").unwrap();

        // Prune with max_entries = 2:
        // - `stale-missing` is removed because it is absent from both host_store and broker_store.
        // - `live-host-1` (oldest live entry) is evicted to satisfy max_entries = 2.
        // - `live-broker-1` (present only in .broker-store) and `live-host-2` survive.
        let removed = prune_nar_hash_cache(&cache_dir, &host_store, &broker_store, 2);
        assert_eq!(removed, 2);
        assert!(!cache_dir.join("stale-missing").exists());
        assert!(!cache_dir.join(".live-host-1.123.1.tmp").exists());
        assert!(!cache_dir.join("live-host-1").exists());
        assert!(cache_dir.join("live-broker-1").exists());
        assert!(cache_dir.join("live-host-2").exists());
    }
}
