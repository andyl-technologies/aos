//! Builders for git commands run against apm-managed repositories.
//!
//! Registry clones and cache repositories are apm's data store: their
//! behavior must not change with the host's git configuration. A
//! `~/.gitconfig` that enables `commit.gpgsign`, redirects `core.hooksPath`,
//! or seeds `init.templateDir` would otherwise alter — or break — registry
//! operations. Signing in particular is managed entirely by apm, through
//! inline `-c gpg.format=ssh -c user.signingkey=…` configuration and the
//! committed trust roster.
//!
//! Local object and ref operations therefore run **hermetically**: global
//! and system git configuration are hidden ([`hermetic`]). Network
//! transport — push, pull, fetch — keeps the host environment
//! ([`transport`]): credential helpers, proxies, and `url.<base>.insteadOf`
//! rewrites are host concerns apm must honor.
//!
//! This module is **test-only** (gated by `#[cfg(any(test, feature = "test-support"))]`):
//! production registry operations use libgit2 and never exec `git`. It survives
//! to build hermetic git fixtures in tests.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::thread;
use std::time::{Duration, Instant};

const SSH_KEYGEN_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_KEYGEN_PROBE_MAX_OUTPUT_BYTES: usize = 64 * 1024;
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Environment overrides hiding the host's git configuration.
const HERMETIC_ENV: [(&str, &str); 2] = [
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_SYSTEM", "/dev/null"),
];

static SSH_KEYGEN: LazyLock<Option<PathBuf>> = LazyLock::new(find_working_ssh_keygen);

/// Build a git command for local object and ref operations.
///
/// Global and system configuration are hidden; only repo-local
/// configuration and inline `-c` flags apply.
pub fn hermetic() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.envs(HERMETIC_ENV);
    cmd
}

/// Build a git command for network transport (push, pull, fetch).
///
/// Deliberately inherits the host configuration network operations depend on:
/// credential helpers, proxies, and `url.<base>.insteadOf` rewrites. Proxies
/// and rewrites travel through the environment and git config we inherit, but
/// a bare-name credential helper (`helper = manager`, `osxkeychain`, …) is a
/// host binary git resolves through `PATH` — and the `aos`/`apm`/`apr`
/// wrappers have replaced `PATH` with a minimal hermetic tool set, stashing
/// the caller's original value in `AOS_HOST_PATH`. We therefore append
/// `AOS_HOST_PATH` *after* the hermetic entries ([`transport_env_path`]): the
/// AOS-built git, ssh, and friends still win, while host-only helpers become
/// resolvable. Outside the wrappers (`AOS_HOST_PATH` unset) `PATH` is left
/// untouched.
pub fn transport() -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    if let Some(path) = transport_env_path() {
        cmd.env("PATH", path);
    }
    cmd
}

/// Resolve the `PATH` a network-transport command should run with, reading
/// the live process environment.
///
/// Returns `None` when `AOS_HOST_PATH` is unset, signaling that the command
/// should inherit the process `PATH` unchanged.
fn transport_env_path() -> Option<OsString> {
    transport_path(std::env::var_os("PATH"), std::env::var_os("AOS_HOST_PATH"))
}

/// Concatenate the hermetic `PATH` and the caller's host `PATH`, hermetic
/// first, dropping duplicate directories while preserving order.
///
/// `host_path` is the caller's original `PATH` (stashed in `AOS_HOST_PATH` by
/// the wrappers). Returns `None` when it is absent — the command then inherits
/// the process `PATH` rather than reconstructing it — so AOS-built tools keep
/// priority and host-only credential helpers are reachable as a fallback.
fn transport_path(
    hermetic_path: Option<OsString>,
    host_path: Option<OsString>,
) -> Option<OsString> {
    let host_path = host_path?;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for source in [hermetic_path, Some(host_path)].into_iter().flatten() {
        for dir in std::env::split_paths(&source) {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    std::env::join_paths(dirs).ok()
}

/// Add a `gpg.ssh.program` override when a working signer was discovered.
///
/// Some non-AOS host environments can execute the AOS-built `git` but the
/// matching AOS-built `ssh-keygen` cannot resolve the caller's uid through
/// host NSS, causing Git SSH signing to fail before it reads the key. The
/// wrapper still keeps host Git configuration hidden; this only points Git's
/// SSH signing/verifying subprocess at a signer that proved it can complete an
/// actual `ssh-keygen -Y sign` operation.
pub fn add_ssh_program_config(command: &mut std::process::Command) {
    if let Some(path) = SSH_KEYGEN.as_deref() {
        command
            .arg("-c")
            .arg(format!("gpg.ssh.program={}", path.display()));
    }
}

fn find_working_ssh_keygen() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("AOS_GIT_SSH_PROGRAM") {
        candidates.push(PathBuf::from(path));
    }
    for env_var in ["AOS_HOST_PATH", "PATH"] {
        let Some(path) = std::env::var_os(env_var) else {
            continue;
        };
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("ssh-keygen");
            if !candidates.iter().any(|seen| seen == &candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.is_file() && ssh_keygen_can_sign(candidate))
}

fn ssh_keygen_can_sign(candidate: &Path) -> bool {
    let Ok(tmp) = tempfile::TempDir::new() else {
        return false;
    };
    let key = tmp.path().join("key");
    let mut keygen = Command::new(candidate);
    keygen
        .env_remove("LD_LIBRARY_PATH")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "aos-registry", "-f"])
        .arg(&key);
    if !run_probe_bounded(
        keygen,
        SSH_KEYGEN_PROBE_TIMEOUT,
        SSH_KEYGEN_PROBE_MAX_OUTPUT_BYTES,
    ) {
        return false;
    }

    let payload = tmp.path().join("payload");
    if std::fs::write(&payload, b"aos-registry").is_err() {
        return false;
    }

    let mut sign = Command::new(candidate);
    sign.env_remove("LD_LIBRARY_PATH")
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(&key)
        .arg("-n")
        .arg("git")
        .arg(&payload);
    run_probe_bounded(
        sign,
        SSH_KEYGEN_PROBE_TIMEOUT,
        SSH_KEYGEN_PROBE_MAX_OUTPUT_BYTES,
    )
}

/// Runs a probe command with bounded stdout/stderr draining and a wall-clock
/// timeout, returning `true` only if the child exits zero within `timeout` and
/// neither stream exceeds `max_output_bytes`.
fn run_probe_bounded(mut cmd: Command, timeout: Duration, max_output_bytes: usize) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        thread::spawn(move || {
            aos_core::io::read_bounded_draining(&mut pipe, max_output_bytes)
                .map(|(_, truncated)| !truncated)
                .unwrap_or(false)
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        thread::spawn(move || {
            aos_core::io::read_bounded_draining(&mut pipe, max_output_bytes)
                .map(|(_, truncated)| !truncated)
                .unwrap_or(false)
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(PROBE_POLL_INTERVAL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout_ok = stdout_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or(true);
    let stderr_ok = stderr_handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or(true);

    status.is_some_and(|exit| exit.success()) && stdout_ok && stderr_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    fn assert_hermetic_envs<'a>(envs: impl Iterator<Item = (&'a OsStr, Option<&'a OsStr>)>) {
        let envs: Vec<_> = envs.collect();
        for (key, value) in HERMETIC_ENV {
            assert!(
                envs.contains(&(OsStr::new(key), Some(OsStr::new(value)))),
                "expected {key}={value} in {envs:?}"
            );
        }
    }

    #[test]
    fn hermetic_hides_host_config() {
        assert_hermetic_envs(hermetic().get_envs());
    }

    #[test]
    fn transport_does_not_hide_host_config() {
        // Unlike `hermetic()`, transport must never neutralize the host git
        // config network operations depend on (credential helpers, proxies,
        // URL rewrites). It may set `PATH`, but never the config-hiding vars.
        for (key, _) in HERMETIC_ENV {
            assert!(
                transport().get_envs().all(|(k, _)| k != OsStr::new(key)),
                "transport must not set {key}"
            );
        }
    }

    #[test]
    fn transport_path_appends_host_after_hermetic() {
        let hermetic = std::env::join_paths(["/aos/bin", "/aos/git/bin"]).unwrap();
        let host = std::env::join_paths(["/usr/bin", "/aos/bin"]).unwrap();
        let combined = transport_path(Some(hermetic), Some(host)).expect("host path present");
        let dirs: Vec<_> = std::env::split_paths(&combined).collect();
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/aos/bin"),
                PathBuf::from("/aos/git/bin"),
                PathBuf::from("/usr/bin"),
            ],
            "hermetic entries first, host-only entries appended, duplicates dropped"
        );
    }

    #[test]
    fn transport_path_without_host_inherits() {
        let hermetic = std::env::join_paths(["/aos/bin"]).unwrap();
        assert!(transport_path(Some(hermetic), None).is_none());
    }

    #[test]
    fn run_probe_bounded_kills_hanging_command_on_timeout() {
        let Some(sleep) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("sleep"))
                .find(|candidate| candidate.is_file())
        }) else {
            return;
        };
        let mut cmd = Command::new(sleep);
        cmd.arg("30");
        let started = Instant::now();
        assert!(!run_probe_bounded(cmd, Duration::from_millis(100), 1024));
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
