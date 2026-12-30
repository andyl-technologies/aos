//! Privileged helper subprocess runners and filesystem ownership utilities.
//!
//! Resolves `aos-sbx-*` helper binaries on the daemon's fixed `helper_path`,
//! passes JSON job payloads via stdin or environment, relocates inherited FDs
//! safely in `pre_exec`, and wraps store/bind synchronization calls.

use std::fs;
use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::layout::{run_dir, sandbox_dir};
use aos_sandbox_core::nesting::effective_disclosure_domain;
use serde_json::{Value, json};

use crate::state::LoadedSandbox;
use crate::store_helper::domain_store_slug;
use crate::sys::{lchown_path, lookup_user};

use super::DaemonConfig;

/// Returns whether a helper executable named `name` exists on `config.helper_path`.
pub(crate) fn helper_exists(config: &DaemonConfig, name: &str) -> bool {
    for dir in config.helper_path.split(':') {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

/// Resolves the absolute path of helper `name` on `config.helper_path`, falling
/// back to `name` so `Command::new` surfaces a standard spawn error.
pub(crate) fn resolve_helper_path(config: &DaemonConfig, name: &str) -> String {
    for dir in config.helper_path.split(':') {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    name.to_string()
}

/// Spawns a helper command with `job` serialized on stdin and optional client
/// socket duplicated onto FD 3.
pub(crate) fn run_helper(
    config: &DaemonConfig,
    call: &HelperCall,
    job: &Value,
    client_fd: Option<i32>,
) -> Result<String, String> {
    run_helper_with_extra_fds(config, call, job, client_fd, &[])
}

/// Spawns a helper command passing `job` on stdin, optional `client_fd` on FD 3,
/// and `extra_fds` on consecutive FDs `4..4 + extra_fds.len()`.
pub(crate) fn run_helper_with_extra_fds(
    config: &DaemonConfig,
    call: &HelperCall,
    job: &Value,
    client_fd: Option<i32>,
    extra_fds: &[i32],
) -> Result<String, String> {
    let argv = call.argv();
    let prog = resolve_helper_path(config, &argv[0]);
    let mut cmd = Command::new(&prog);
    cmd.args(&argv[1..])
        .env("PATH", &config.helper_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if client_fd.is_some() || !extra_fds.is_empty() {
        let extra = extra_fds.to_vec();
        // SAFETY: `pre_exec` dups the client socket onto FD 3 and any extra FDs onto
        // consecutive FDs `4..4 + extra.len()` without `FD_CLOEXEC`, relocating any
        // source FDs first so `dup2` cannot clobber a not-yet-moved source FD.
        unsafe {
            cmd.pre_exec(move || {
                let mut pairs: Vec<(i32, i32)> = Vec::new();
                if let Some(fd) = client_fd {
                    pairs.push((fd, 3));
                }
                for (idx, &src) in extra.iter().enumerate() {
                    pairs.push((src, 4 + i32::try_from(idx).unwrap_or(0)));
                }
                // Relocate any source FD that collides with another target FD into a high temp FD.
                let targets: Vec<i32> = pairs.iter().map(|&(_, dst)| dst).collect();
                let mut tmp_fds: Vec<i32> = Vec::new();
                for (src, _) in &mut pairs {
                    if targets.contains(src) {
                        let moved = libc::fcntl(*src, libc::F_DUPFD_CLOEXEC, 64);
                        if moved < 0 {
                            return Err(io::Error::last_os_error());
                        }
                        *src = moved;
                        tmp_fds.push(moved);
                    }
                }
                for &(src, dst) in &pairs {
                    if src != dst {
                        if libc::dup2(src, dst) < 0 {
                            return Err(io::Error::last_os_error());
                        }
                    } else {
                        let flags = libc::fcntl(dst, libc::F_GETFD);
                        if flags >= 0 {
                            let _ = libc::fcntl(dst, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                        }
                    }
                }
                for tmp in tmp_fds {
                    let _ = libc::close(tmp);
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", call.program().name()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = serde_json::to_vec(job).map_err(|e| format!("encode job: {e}"))?;
        let _ = stdin.write_all(&bytes);
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", call.program().name()))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let last_line = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("helper failed")
            .to_string();
        Err(last_line)
    }
}

/// Spawns a helper command with `job` in `AOS_SBX_JOB` and copies the client
/// `stream` directly into the helper's stdin (used for streaming Terrane seed packs).
pub(crate) fn run_helper_with_stdin_stream(
    config: &DaemonConfig,
    call: &HelperCall,
    job: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let argv = call.argv();
    let prog = resolve_helper_path(config, &argv[0]);
    let mut cmd = Command::new(&prog);
    cmd.args(&argv[1..])
        .env("PATH", &config.helper_path)
        .env("AOS_SBX_JOB", job.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", call.program().name()))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = io::copy(stream, &mut stdin);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("wait {}: {e}", call.program().name()))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("seed failed")
            .to_string())
    }
}

/// Searches `candidates` in priority order and returns the first existing
/// regular file containing a valid mountable `.trnindex`.
fn find_valid_scoped_index(candidates: &[PathBuf]) -> Option<PathBuf> {
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(candidate) else {
            continue;
        };
        if terrane_sdk::index::IndexView::validate_mount(&bytes).is_ok() {
            return Some(candidate.clone());
        }
    }
    None
}

/// Resolves a precompiled `.trnindex` path for `StoreMode::ScopedFuse` from
/// sandbox-local state, base-image metadata, or domain-partitioned Terrane
/// store indices so `terrane-fuse` activates on non-empty closures (returning
/// `None` so `aos-sbx-store` falls back cleanly to bind-mounts otherwise).
fn resolve_scoped_store_index(
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    domain: &str,
) -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from(sandbox_dir(sbx.meta.id)).join("store.trnindex"),
        PathBuf::from(run_dir(sbx.meta.id)).join("store.trnindex"),
    ];
    if !sbx.spec.base.is_empty() {
        candidates.push(Path::new(&sbx.spec.base).join("etc/aos-sandbox-store.trnindex"));
    }
    if !policy.terrane.store.is_empty()
        && let Ok(slug) = domain_store_slug(domain)
    {
        candidates.push(
            Path::new(&policy.terrane.store)
                .join("indices")
                .join(format!("{slug}.trnindex")),
        );
    }
    find_valid_scoped_index(&candidates)
}

/// Builds the JSON job payload passed to `aos-sbx-store sync`.
fn build_store_sync_job(config: &DaemonConfig, policy: &HostPolicy, sbx: &LoadedSandbox) -> Value {
    let is_ephemeral = sbx.spec.init_mode == aos_sandbox_core::spec::InitMode::Ephemeral;
    let use_scoped_fuse = policy.terrane.enabled
        && (sbx.spec.nesting.build_broker || is_ephemeral)
        && helper_exists(config, "terrane-fuse");
    let store_mode = if use_scoped_fuse {
        "scoped-fuse"
    } else if sbx.spec.nesting.build_broker || is_ephemeral {
        "broker"
    } else {
        "local"
    };
    let domain = effective_disclosure_domain(&sbx.spec, sbx.meta.disclosure_taint.as_deref())
        .unwrap_or_else(|_| "public".to_string());
    let scoped_index = if use_scoped_fuse {
        resolve_scoped_store_index(policy, sbx, &domain).map(|p| p.to_string_lossy().into_owned())
    } else {
        None
    };

    let mut job = json!({
        "desired": sbx.spec.roots,
        "init": policy.init,
        "base": sbx.spec.base,
        "slot": sbx.meta.slot,
        "uidBase": policy.uid_base,
        "storeMode": store_mode,
        "ephemeral": is_ephemeral,
        "domain": domain,
        "terraneIpcDir": policy.terrane.ipc_dir,
    });
    if let Some(idx) = scoped_index
        && let Some(obj) = job.as_object_mut()
    {
        obj.insert("scopedIndex".to_string(), Value::String(idx));
    }
    job
}

/// Synchronizes the sandbox's mounted Nix store closure via `aos-sbx-store`.
pub(crate) fn run_store_sync_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
) -> Result<(), String> {
    if !helper_exists(config, "aos-sbx-store") {
        return Ok(());
    }
    let job = build_store_sync_job(config, policy, sbx);
    run_helper(config, &HelperCall::StoreSync(sbx.meta.id), &job, None).map(|_| ())
}

/// Synchronizes host/export/Terrane attachments for a sandbox via `aos-sbx-bind`.
pub(crate) fn run_bind_sync_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
) -> Result<(), String> {
    if !helper_exists(config, "aos-sbx-bind") {
        return Ok(());
    }
    let (owner_home, owner_gid, owner_groups) =
        lookup_user(sbx.meta.owner).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let attach_roots: Vec<String> = policy
        .attach_roots
        .iter()
        .map(|root| root.resolve(&owner_home).to_string())
        .collect();
    let job = json!({
        "owner": {
            "uid": sbx.meta.owner,
            "gid": owner_gid,
            "groups": owner_groups,
        },
        "user": sbx.spec.user,
        "group": sbx.spec.group,
        "slot": sbx.meta.slot,
        "uidBase": policy.uid_base,
        "attachRoots": attach_roots,
        "terraneStore": policy.terrane.store,
        "terraneIpcDir": policy.terrane.ipc_dir,
        "terraneIssuers": policy.terrane.issuers,
        "attachments": sbx.spec.attachments.iter().map(|a| a.to_json()).collect::<Vec<_>>(),
    });
    run_helper(config, &HelperCall::BindSync(sbx.meta.id), &job, None).map(|_| ())
}

/// Recursively applies `lchown` to every entry under `root` without following symlinks.
pub(crate) fn lchown_tree_recursive(root: &Path, uid: u32, gid: u32) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let _ = lchown_path(&path, uid, gid);
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_dir()
            && let Ok(entries) = fs::read_dir(&path)
        {
            for entry in entries.flatten() {
                stack.push(entry.path());
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use aos_sandbox_core::addr::Cidr;
    use aos_sandbox_core::host_policy::{HostPolicy, TerranePolicy};
    use aos_sandbox_core::nesting::NestingSpec;
    use aos_sandbox_core::spec::{InitMode, Limits, Network, Spec};
    use terrane_sdk::{BlobId, FileId};

    use super::build_store_sync_job;
    use crate::daemon_server::DaemonConfig;
    use crate::scoped_store::compile_scoped_store_index;
    use crate::state::{LoadedSandbox, Meta};

    #[test]
    fn build_store_sync_job_wires_scoped_index_for_scoped_fuse_and_skips_corrupt_index() {
        let dir = tempfile::tempdir().unwrap();
        let helper_dir = dir.path().join("bin");
        let base_dir = dir.path().join("base");
        let terrane_store = dir.path().join("terrane");
        fs::create_dir_all(&helper_dir).unwrap();
        fs::create_dir_all(base_dir.join("etc")).unwrap();
        fs::create_dir_all(terrane_store.join("indices")).unwrap();
        fs::write(helper_dir.join("terrane-fuse"), b"#!/bin/sh\n").unwrap();

        let mut config = DaemonConfig::from_env();
        config.helper_path = helper_dir.to_string_lossy().into_owned();

        let policy = HostPolicy {
            users: 100,
            admins: 0,
            uid_base: 1_048_576,
            project_base: 1000,
            subnet: Cidr::parse("10.200.0.0/16").unwrap(),
            capacity: 64,
            pool: 1024 * 1024 * 1024,
            max_per_user: 8,
            max_disk: 512 * 1024 * 1024,
            max_memory: 512 * 1024 * 1024,
            max_cpu: 200,
            max_tasks: 256,
            bases: Vec::new(),
            attach_roots: Vec::new(),
            secret_roots: Vec::new(),
            socket_roots: Vec::new(),
            destinations: Vec::new(),
            internet: false,
            publish_low: 10_000,
            publish_high: 20_000,
            init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
            terrane: TerranePolicy {
                enabled: true,
                store: terrane_store.to_string_lossy().into_owned(),
                ipc_dir: "/run/terrane".to_string(),
                domains: vec!["public".to_string()],
                issuers: Vec::new(),
            },
            host_registry: None,
            allow_kvm: false,
            root_exempt_from_max_per_user: false,
        };

        let spec = Spec {
            version: 1,
            name: "fuse-test".to_string(),
            base: base_dir.to_string_lossy().into_owned(),
            limits: Limits {
                memory: 256 * 1024 * 1024,
                cpu: 100,
                tasks: 64,
                disk: 256 * 1024 * 1024,
            },
            network: Network {
                dns: false,
                allow: Vec::new(),
                publish: Vec::new(),
                host_allowlist: Vec::new(),
                proxy_only: false,
            },
            roots: Vec::new(),
            caches: Vec::new(),
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            env: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            fuse: false,
            kvm: false,
            nesting: NestingSpec {
                build_broker: true,
                ..NestingSpec::default()
            },
            init_mode: InitMode::Systemd,
        };

        let sbx = LoadedSandbox {
            meta: Meta {
                id: 99_999,
                owner: 1000,
                slot: 1,
                created: 1,
                disclosure_taint: None,
            },
            spec,
            access: Vec::new(),
            guest_users: BTreeMap::new(),
        };

        // 1. Corrupt index file is ignored so `aos-sbx-store` falls back cleanly to bind-mounts.
        let base_idx = base_dir.join("etc/aos-sandbox-store.trnindex");
        fs::write(&base_idx, b"not-a-valid-trnindex").unwrap();
        let job_corrupt = build_store_sync_job(&config, &policy, &sbx);
        assert_eq!(job_corrupt["storeMode"], "scoped-fuse");
        assert_eq!(job_corrupt["domain"], "public");
        assert!(job_corrupt.get("scopedIndex").is_none());

        // 2. Valid compiled `.trnindex` in Terrane domain indices is wired into `scopedIndex`.
        let compiled =
            compile_scoped_store_index(&BTreeMap::new(), &BTreeMap::new(), |blob: BlobId| {
                FileId::from_bytes(*blob.digest().as_bytes())
            })
            .unwrap();
        let domain_idx = terrane_store.join("indices/public.trnindex");
        fs::write(&domain_idx, compiled.index.as_bytes()).unwrap();
        let job_valid = build_store_sync_job(&config, &policy, &sbx);
        assert_eq!(job_valid["storeMode"], "scoped-fuse");
        assert_eq!(
            job_valid["scopedIndex"].as_str(),
            Some(domain_idx.to_string_lossy().as_ref())
        );
    }
}
