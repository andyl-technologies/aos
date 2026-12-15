//! Per-sandbox attenuated Unix-socket listeners (`/run/aos-sandbox/<P>/child.sock`).
//!
//! When a sandbox `P` is started with `spec.nesting.max_depth > 0`, the host
//! daemon binds `Runtime::ChildSocket.path(P)` and bind-mounts it inside `P` at
//! `/run/host/sandbox.sock`. Every connection arriving on that listener is
//! unforgeably tagged with `CallerOrigin::Sandbox { parent_id: P }` by the
//! listening socket itself — never from guest-supplied claims.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use aos_sandbox_core::layout::Runtime;
use tokio::sync::{Semaphore, watch};

use crate::systemd::SystemdClient;

use super::nesting::ensure_private_run_dir;
use super::{DaemonConfig, handle_connection_from_sandbox};

/// Maximum number of concurrent RPC connections served per sandbox `child.sock`,
/// preventing a compromised nested sandbox from exhausting host daemon threads.
pub(crate) const MAX_CONCURRENT_CHILD_CONNECTIONS: usize = 64;

struct ChildListenerEntry {
    shutdown: watch::Sender<bool>,
    socket_path: PathBuf,
}

fn registry() -> &'static Mutex<BTreeMap<u64, ChildListenerEntry>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<u64, ChildListenerEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Binds `/run/aos-sandbox/<parent_id>/child.sock` (mode `0666` inside the
/// sandbox runtime directory) and spawns an accept task forwarding connections
/// to [`handle_connection_from_sandbox`] tagged with `parent_id`.
///
/// # Errors
/// Returns an error string if the socket cannot be bound or chmodded.
pub(crate) fn start_child_listener(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    parent_id: u64,
) -> Result<(), String> {
    stop_child_listener(parent_id);

    ensure_private_run_dir(parent_id)?;
    let socket_path = PathBuf::from(Runtime::ChildSocket.path(parent_id));
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    let std_listener = std::os::unix::net::UnixListener::bind(&socket_path)
        .map_err(|e| format!("bind {}: {e}", socket_path.display()))?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", socket_path.display()))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("set child.sock nonblocking: {e}"))?;
    let listener = tokio::net::UnixListener::from_std(std_listener)
        .map_err(|e| format!("wrap child.sock listener: {e}"))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let cfg = Arc::new(config.clone());
    let sys = Arc::new(systemd.clone());
    let rt_handle = tokio::runtime::Handle::current();
    let conn_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_CHILD_CONNECTIONS));

    tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                },
            };
            let Ok(permit) = Arc::clone(&conn_limiter).try_acquire_owned() else {
                // Drop excess connections immediately when the per-sandbox concurrency
                // ceiling is saturated rather than spawning unbounded threads.
                drop(stream);
                continue;
            };
            let Ok(std_stream) = stream.into_std() else {
                continue;
            };
            if std_stream.set_nonblocking(false).is_err() {
                continue;
            }
            let c = Arc::clone(&cfg);
            let s = Arc::clone(&sys);
            let h = rt_handle.clone();
            std::thread::spawn(move || {
                let _permit = permit;
                let _ = h.block_on(handle_connection_from_sandbox(
                    &c, &s, parent_id, std_stream,
                ));
            });
        }
    });

    if let Ok(mut map) = registry().lock() {
        map.insert(
            parent_id,
            ChildListenerEntry {
                shutdown: shutdown_tx,
                socket_path,
            },
        );
    }
    Ok(())
}

/// Stops any active attenuated child socket listener for `parent_id` and
/// removes `/run/aos-sandbox/<parent_id>/child.sock`.
pub(crate) fn stop_child_listener(parent_id: u64) {
    if let Ok(mut map) = registry().lock()
        && let Some(entry) = map.remove(&parent_id)
    {
        let _ = entry.shutdown.send(true);
        let _ = fs::remove_file(&entry.socket_path);
        return;
    }
    let path = PathBuf::from(Runtime::ChildSocket.path(parent_id));
    if path.exists() {
        let _ = fs::remove_file(path);
    }
}
