//! Socket-activated root daemon (`aos-sandboxd`).
//!
//! Keeps zero mutable state in memory between requests. Every connection reads
//! one length-prefixed JSON frame, identifies the client via `SO_PEERCRED`,
//! opens and validates `/etc/aos/sandbox/policy.json`, runs locks -> checks ->
//! audit -> changes -> reply in the exact order specified by `Sandbox.Daemon`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aos_sandbox_core::addr::format_dotted;
use aos_sandbox_core::alloc::{host_uid, project_id};
use aos_sandbox_core::authz::{
    Grant, Peer, Response, Subject, is_admin, is_host, may_create, may_operate, rank_of,
};
use aos_sandbox_core::daemon::admit;
use aos_sandbox_core::firewall::{egress, host_in, install as fw_install, remove as fw_remove};
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::host_policy::HostPolicy;
use aos_sandbox_core::init_proto::{Account, EnvValue, environment, identity, workdir};
use aos_sandbox_core::layout::{
    Item, POLICY_PATH, RUN_ROOT, Runtime, SLICE, STATE_ROOT, daemon_socket, netns,
    publish_unit, sandbox_dir, socket_unit, unit,
};
use aos_sandbox_core::lifecycle::{Op, Phase, next};
use aos_sandbox_core::report::{AuditRecord, Status, UnitState, observe_phase};
use aos_sandbox_core::spec::{AttachSource, SecretSource, Spec, Target};
use aos_sandbox_core::unit::UnitHost;
use aos_sandbox_core::wire::{JobAction, Request, RequestKind, WireResult, grant_to_json};
use base64::Engine;
use serde_json::{Map, Value, json};

use crate::audit::{AUDIT_JOURNAL_SOCKET, write_audit};
use crate::ipc::{FrameError, read_json_frame, write_json_frame};
use crate::state::{
    LoadedSandbox, Meta, allocate_free_slot, detect_residue_with_units, existing_summaries,
    list_named_entries, list_sandbox_dir_ids, list_sandboxes, load_host_policy, load_sandbox,
    peek_next_id, take_next_id, write_access, write_access_with_mappings, write_meta, write_spec,
};
use crate::sys::{
    FileLock, atomic_write_file, lchown_path, lookup_groupname, lookup_user, lookup_username,
    open_under_allowed_roots_as_user, peer_cred,
};
use crate::systemd::SystemdClient;
use crate::terrane_bridge::{
    materialize_terrane_tree, probe_terrane_health, publish_dir_to_terrane,
    resolve_terrane_tree_verified,
};
use crate::xfs::{get_project_usage, set_project_quota};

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
}

impl DaemonConfig {
    /// Builds configuration from environment overrides and canonical defaults.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            policy_path: PathBuf::from(
                std::env::var("AOS_SANDBOX_POLICY").unwrap_or_else(|_| POLICY_PATH.to_string()),
            ),
            socket_path: PathBuf::from(
                std::env::var("AOS_SANDBOX_SOCKET").unwrap_or_else(|_| daemon_socket()),
            ),
            audit_socket: PathBuf::from(
                std::env::var("AOS_SANDBOX_AUDIT_SOCKET")
                    .unwrap_or_else(|_| AUDIT_JOURNAL_SOCKET.to_string()),
            ),
            nspawn_bin: std::env::var("AOS_SANDBOX_NSPAWN")
                .unwrap_or_else(|_| "systemd-nspawn".to_string()),
            socket_proxyd_bin: std::env::var("AOS_SANDBOX_SOCKET_PROXYD")
                .unwrap_or_else(|_| "systemd-socket-proxyd".to_string()),
            helper_path: std::env::var("AOS_SANDBOX_HELPER_PATH")
                .or_else(|_| std::env::var("PATH"))
                .unwrap_or_else(|_| "/run/current-system/sw/bin".to_string()),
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
    run_startup_recovery(&config, &systemd).await;

    let std_listener =
        acquire_listener(&config.socket_path).map_err(|e| format!("bind daemon socket: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("set listener nonblocking: {e}"))?;
    let listener = tokio::net::UnixListener::from_std(std_listener)
        .map_err(|e| format!("wrap async unix listener: {e}"))?;
    let rt_handle = tokio::runtime::Handle::current();

    loop {
        let (tokio_stream, _) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("accept client: {err}")),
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

async fn run_startup_recovery(config: &DaemonConfig, systemd: &SystemdClient) {
    let policy = load_host_policy(Some(&config.policy_path)).ok();
    let dir_ids = list_sandbox_dir_ids();

    for id in &dir_ids {
        let _lock = FileLock::lock_exclusive(Path::new(&Item::Lock.path(*id))).ok();
        let obs = systemd.observe_unit(&unit(*id)).await;
        if obs.unit_state() != UnitState::Absent {
            if let (Some(pol), Ok(Some(sbx))) = (&policy, load_sandbox(*id)) {
                let all = list_sandboxes().unwrap_or_default();
                let _ = run_net_rules_helper(config, pol, &sbx, &all);
                let _ = run_store_sync_helper(config, pol, &sbx);
                let _ = run_bind_sync_helper(config, pol, &sbx);
            }
        } else {
            let _ = stop_sandbox_resources(config, systemd, policy.as_ref(), *id).await;
        }
    }

    // Clean up orphaned units whose sandbox directory does not exist.
    if let Ok(units) = systemd.list_units_matching("aos-sandbox-*").await {
        for uname in units {
            if let Some(id) = parse_unit_sandbox_id(&uname)
                && !dir_ids.contains(&id)
            {
                let _ = systemd.stop_unit(&uname).await;
            }
        }
    }

    // Clean up orphaned runtime directories and netns files.
    if let Ok(entries) = fs::read_dir(RUN_ROOT) {
        for entry in entries.flatten() {
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u64>().ok())
                && !dir_ids.contains(&id)
            {
                let _ = run_helper(config, &HelperCall::RootfsDown(id), &json!({}), None);
            }
        }
    }
    let netns_root = Path::new(RUN_ROOT).join("netns");
    if let Ok(entries) = fs::read_dir(&netns_root) {
        for entry in entries.flatten() {
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u64>().ok())
                && !dir_ids.contains(&id)
            {
                let job = match &policy {
                    Some(pol) => json!({"script": fw_remove(pol.subnet, id)}),
                    None => json!({}),
                };
                let _ = run_helper(config, &HelperCall::NetDown(id), &job, None);
                let _ = unmount_and_remove_netns(id);
            }
        }
    }
}

fn parse_unit_sandbox_id(unit_name: &str) -> Option<u64> {
    let rest = unit_name.strip_prefix("aos-sandbox-")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

async fn handle_connection(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    mut stream: UnixStream,
) -> Result<(), String> {
    let cred = peer_cred(stream.as_fd()).map_err(|e| format!("SO_PEERCRED: {e}"))?;
    let raw_req = match read_json_frame(&mut stream) {
        Ok(val) => val,
        Err(FrameError::TooLarge(_)) => return Ok(()),
        Err(FrameError::Eof) => return Ok(()),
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

    let authz_pol = policy.authz_policy();
    let (peer_home, peer_groups) = match lookup_user(cred.uid) {
        Ok((home, _gid, groups)) => (home, groups),
        Err(_) => ("/nonexistent".to_string(), vec![cred.gid]),
    };
    let peer = Peer {
        uid: cred.uid,
        groups: peer_groups,
    };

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

    // Global host-peer gate: sandbox UIDs are always denied before any state inspection.
    if !is_host(&authz_pol, &peer) {
        let reply = audit_and_reply(
            config,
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

    match request {
        Request::List => {
            let show_all = raw_req.get("all").and_then(Value::as_bool).unwrap_or(false);
            let audit = AuditRecord {
                verb: "list".to_string(),
                sandbox: None,
                peer_uid: cred.uid,
                peer_pid: cred.pid,
                result: WireResult::Decided(Response::Ok),
                created: None,
                detail: None,
            };
            if write_audit(&config.audit_socket, &audit).is_err() {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }
            let all = list_sandboxes().unwrap_or_default();
            let mut entries = Vec::new();
            for (id, sbx) in all {
                let obs = systemd.observe_unit(&unit(id)).await;
                let phase = observe_phase(true, obs.unit_state());
                let rec = sbx.authz_record(phase);
                if rank_of(&authz_pol, &peer, &rec) >= 1 {
                    let directly_related = sbx.meta.owner == peer.uid
                        || sbx.access.iter().any(|g| match g.subject {
                            aos_sandbox_core::authz::Subject::User(u) => u == peer.uid,
                            aos_sandbox_core::authz::Subject::Group(gid) => {
                                peer.groups.contains(&gid)
                            }
                        });
                    if show_all || directly_related || !is_admin(&authz_pol, &peer) {
                        let mut entry = json!({
                            "id": id,
                            "name": sbx.spec.name,
                            "owner": sbx.meta.owner,
                            "phase": phase.as_str(),
                            "slot": sbx.meta.slot,
                            "busy": FileLock::is_busy(Path::new(&Item::Lock.path(id))),
                        });
                        if let Some(owner_name) = lookup_username(sbx.meta.owner)
                            && let Some(obj) = entry.as_object_mut()
                        {
                            obj.insert("ownerName".to_string(), json!(owner_name));
                        }
                        entries.push(entry);
                    }
                }
            }
            let _ = write_json_frame(
                &mut stream,
                &json!({"version": 1, "result": "ok", "sandboxes": entries}),
            );
        }

        Request::Limits => {
            let allowed = may_create(&authz_pol, &peer);
            let res = if allowed {
                WireResult::Decided(Response::Ok)
            } else {
                WireResult::Decided(Response::Denied)
            };
            let body = if allowed {
                let mut obj = policy.to_json().as_object().cloned().unwrap_or_default();
                obj.insert("terrane".to_string(), probe_terrane_health(&policy.terrane));
                obj.insert("version".to_string(), json!(1));
                obj.insert("result".to_string(), json!("ok"));
                Value::Object(obj)
            } else {
                json!({"version": 1, "result": "denied"})
            };
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: "limits".to_string(),
                    sandbox: None,
                    peer_uid: cred.uid,
                    peer_pid: cred.pid,
                    result: res,
                    created: None,
                    detail: None,
                },
                body,
            );
            let _ = write_json_frame(&mut stream, &reply);
        }

        Request::Create { spec, grants, seed } => {
            let dry_run = raw_req
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let seed_terrane = raw_req.get("seed_terrane").cloned();
            let config_modules = match parse_config_modules(raw_req.get("config_modules")) {
                Ok(mods) => mods,
                Err(_) => {
                    send_simple_audited(
                        config,
                        &mut stream,
                        "create",
                        None,
                        &peer,
                        cred.pid,
                        WireResult::Invalid,
                    );
                    return Ok(());
                }
            };
            handle_create(
                config,
                &policy,
                &peer,
                &peer_home,
                cred.pid,
                spec,
                grants,
                seed,
                seed_terrane,
                config_modules,
                dry_run,
                &mut stream,
            )?;
        }

        Request::Fork { id, name, .. } => {
            let from_snapshot = raw_req
                .get("from_snapshot")
                .and_then(Value::as_str)
                .map(str::to_string);
            handle_fork(
                config,
                systemd,
                &policy,
                &peer,
                &peer_home,
                cred.pid,
                id,
                name,
                from_snapshot,
                &mut stream,
            )
            .await?;
        }

        Request::Start { id, .. } => {
            let supplied = extract_supplied_secrets(&raw_req);
            handle_start(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                supplied,
                &mut stream,
            )
            .await?;
        }

        Request::Stop(id) | Request::Repair(id) => {
            let verb = request.verb();
            let dry_run = verb == "repair"
                && raw_req
                    .get("dry_run")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let Some(_lock) =
                FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
                    .map_err(|e| format!("lock sandbox {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::Stop) {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            if verb == "stop" && next(phase, Op::Stop).is_none() {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Rejected),
                );
                return Ok(());
            }
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: verb.to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: dry_run.then(|| "dry-run".to_string()),
                },
            )
            .is_err()
            {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }

            if dry_run {
                let pub_units = systemd
                    .list_units_matching(&format!("aos-sandbox-{id}-pub-*"))
                    .await
                    .unwrap_or_default();
                let residue = detect_residue_with_units(id, &pub_units);
                let mut actions: Vec<&str> = Vec::new();
                if phase.active() {
                    actions.push("stop-unit");
                }
                for r in &residue {
                    match r {
                        aos_sandbox_core::report::Residue::Publish => actions.push("stop-publish"),
                        aos_sandbox_core::report::Residue::Binds => actions.push("unmount-binds"),
                        aos_sandbox_core::report::Residue::Store => actions.push("unmount-store"),
                        aos_sandbox_core::report::Residue::Net => actions.push("teardown-net"),
                        aos_sandbox_core::report::Residue::Rootfs => actions.push("unmount-rootfs"),
                    }
                }
                let _ = write_json_frame(
                    &mut stream,
                    &json!({
                        "version": 1,
                        "result": "ok",
                        "dry_run": true,
                        "phase": phase.as_str(),
                        "residue": residue,
                        "actions": actions,
                    }),
                );
                return Ok(());
            }

            let reply = match stop_sandbox_resources(config, systemd, Some(&policy), id).await {
                Ok(()) => json!({"version": 1, "result": "ok"}),
                Err((step, message)) => {
                    json!({"version": 1, "result": "failed", "step": step, "message": message})
                }
            };
            let _ = write_json_frame(&mut stream, &reply);
        }

        Request::Freeze(id) => {
            handle_freeze_thaw(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                true,
                &mut stream,
            )
            .await?;
        }
        Request::Thaw(id) => {
            handle_freeze_thaw(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                false,
                &mut stream,
            )
            .await?;
        }

        Request::Remove(id) => {
            handle_remove(config, systemd, &policy, &peer, cred.pid, id, &mut stream).await?;
        }

        Request::Status(id) | Request::Stats(id) => {
            let verb = request.verb();
            let Some(_lock) = FileLock::lock_existing_dir_shared(Path::new(&Item::Lock.path(id)))
                .map_err(|e| format!("lock {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::View) {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: verb.to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
            )
            .is_err()
            {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }

            let proj = project_id(policy.project_base, sbx.meta.slot);
            let disk_used = u32::try_from(proj)
                .ok()
                .and_then(|p| get_project_usage(Path::new(STATE_ROOT), p).ok())
                .unwrap_or(0);
            let residue = if phase == Phase::Stopped {
                let pub_units = systemd
                    .list_units_matching(&format!("aos-sandbox-{id}-pub-*"))
                    .await
                    .unwrap_or_default();
                detect_residue_with_units(id, &pub_units)
            } else {
                Vec::new()
            };
            let status = Status {
                id,
                name: sbx.spec.name.clone(),
                owner: sbx.meta.owner,
                phase,
                slot: sbx.meta.slot,
                busy: FileLock::is_busy(Path::new(&Item::Lock.path(id))),
                unit: unit(id),
                uid_first: host_uid(policy.uid_base, sbx.meta.slot, 0),
                project: proj,
                address: format_dotted(policy.address(sbx.meta.slot as u32)),
                memory_current: obs.memory_current,
                memory_peak: obs.memory_peak,
                memory_max: sbx.spec.limits.memory,
                cpu_usage: obs.cpu_usage,
                cpu_throttled: obs.cpu_throttled,
                tasks_current: obs.tasks_current,
                tasks_max: sbx.spec.limits.tasks,
                disk_used,
                disk_quota: sbx.spec.limits.disk,
                oom_kills: obs.oom_kills,
                roots: sbx.spec.roots.clone(),
                snapshots: list_named_entries(&PathBuf::from(sandbox_dir(id)).join("snapshots")),
                exports: list_named_entries(&PathBuf::from(sandbox_dir(id)).join("exports")),
                attachments: sbx
                    .spec
                    .attachments
                    .iter()
                    .map(|a| a.name.clone())
                    .collect(),
                residue,
            };
            let mut obj = serde_json::to_value(&status)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            obj.insert("version".to_string(), json!(1));
            obj.insert("result".to_string(), json!("ok"));
            if let Some(owner_name) = lookup_username(sbx.meta.owner) {
                obj.insert("ownerName".to_string(), json!(owner_name));
            }
            obj.insert("configModules".to_string(), json!(list_config_modules(id)));
            obj.insert("network".to_string(), sbx.spec.network.to_json());
            obj.insert("spec".to_string(), sbx.spec.to_json());
            obj.insert(
                "caches".to_string(),
                collect_cache_status(id, &sbx.spec.caches),
            );
            let _ = write_json_frame(&mut stream, &Value::Object(obj));
        }

        Request::Access(id) => {
            let Some(_lock) = FileLock::lock_existing_dir_shared(Path::new(&Item::Lock.path(id)))
                .map_err(|e| format!("lock {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "access",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "access",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::View) {
                send_simple_audited(
                    config,
                    &mut stream,
                    "access",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            let enriched_grants: Vec<Value> = sbx
                .access
                .iter()
                .map(|grant| {
                    let mut val = grant_to_json(grant);
                    if let Some(obj) = val.as_object_mut() {
                        let subj_name = match grant.subject {
                            Subject::User(u) => lookup_username(u),
                            Subject::Group(g) => lookup_groupname(g),
                        };
                        if let Some(name) = subj_name {
                            obj.insert("subjectName".to_string(), json!(name));
                        }
                        if let Some(guest_user) = sbx.guest_users.get(&grant.subject) {
                            obj.insert("guestUser".to_string(), json!(guest_user));
                        }
                    }
                    val
                })
                .collect();
            let mut body = json!({
                "version": 1,
                "result": "ok",
                "owner": sbx.meta.owner,
                "grants": enriched_grants,
            });
            if let Some(owner_name) = lookup_username(sbx.meta.owner)
                && let Some(obj) = body.as_object_mut()
            {
                obj.insert("ownerName".to_string(), json!(owner_name));
            }
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: "access".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
                body,
            );
            let _ = write_json_frame(&mut stream, &reply);
        }

        Request::Sessions(id) => {
            let Some(_lock) = FileLock::lock_existing_dir_shared(Path::new(&Item::Lock.path(id)))
                .map_err(|e| format!("lock {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "sessions",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "sessions",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::View) {
                send_simple_audited(
                    config,
                    &mut stream,
                    "sessions",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            let sessions = if phase == Phase::Running {
                let live_guest: Vec<Value> = match run_helper(
                    config,
                    &HelperCall::ExecRun(id),
                    &json!({"do": "sessions"}),
                    None,
                ) {
                    Ok(stdout) => serde_json::from_str::<Vec<Value>>(&stdout).unwrap_or_default(),
                    Err(_) => Vec::new(),
                };
                let root_path = PathBuf::from(Runtime::Root.path(id));
                session_registry().merge_live_sessions(id, &root_path, &live_guest)
            } else {
                session_registry().clear_sandbox(id);
                Vec::new()
            };
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: "sessions".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
                json!({
                    "version": 1,
                    "result": "ok",
                    "sessions": sessions,
                }),
            );
            let _ = write_json_frame(&mut stream, &reply);
        }

        Request::Wait(id) => {
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "wait",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::View) {
                send_simple_audited(
                    config,
                    &mut stream,
                    "wait",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: "wait".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
            )
            .is_err()
            {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }
            let target = raw_req
                .get("for")
                .and_then(Value::as_str)
                .unwrap_or("stopped");
            let timeout_secs = raw_req
                .get("timeout")
                .and_then(Value::as_u64)
                .unwrap_or(300);
            let deadline =
                tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
            loop {
                let exists = Path::new(&sandbox_dir(id)).is_dir();
                let cur_obs = systemd.observe_unit(&unit(id)).await;
                let cur = observe_phase(exists, cur_obs.unit_state());
                if cur.as_str() == target {
                    let _ = write_json_frame(
                        &mut stream,
                        &json!({"version": 1, "result": "ok", "phase": cur.as_str()}),
                    );
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    let _ = write_json_frame(
                        &mut stream,
                        &json!({"version": 1, "result": "failed", "step": "wait", "message": "timed out"}),
                    );
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }

        Request::Snapshots(id) | Request::Exports(id) => {
            let verb = request.verb();
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::View) {
                send_simple_audited(
                    config,
                    &mut stream,
                    verb,
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            let subdir = if verb == "snapshots" {
                "snapshots"
            } else {
                "exports"
            };
            let names = list_named_entries(&PathBuf::from(sandbox_dir(id)).join(subdir));
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: verb.to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
                json!({"version": 1, "result": "ok", "names": names}),
            );
            let _ = write_json_frame(&mut stream, &reply);
        }

        Request::Exec { id, command } => {
            handle_exec(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                command,
                &raw_req,
                &mut stream,
            )
            .await?;
        }

        Request::Job { id, job, action } => {
            handle_job(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                job,
                action,
                &raw_req,
                &mut stream,
            )
            .await?;
        }

        Request::Dial { id, port } => {
            handle_dial(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                port,
                &mut stream,
            )
            .await?;
        }

        Request::Logs(id) | Request::Events(id) => {
            handle_logs(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                matches!(request, Request::Events(_)),
                &raw_req,
                &mut stream,
            )
            .await?;
        }

        Request::Snapshot { id, name } => {
            handle_simple_rootfs_op(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                Op::Snapshot,
                "snapshot",
                Some(name.clone()),
                |sbx| {
                    (
                        HelperCall::RootfsSnapshot(id, name.clone()),
                        json!({"roots": sbx.spec.roots}),
                    )
                },
                &mut stream,
            )
            .await?;
        }

        Request::Restore { id, name } => {
            let Some(_lock) =
                FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
                    .map_err(|e| format!("lock {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "restore",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(mut sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "restore",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if !may_operate(&authz_pol, &peer, &rec, Op::Restore) {
                send_simple_audited(
                    config,
                    &mut stream,
                    "restore",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            if next(phase, Op::Restore).is_none() {
                send_simple_audited(
                    config,
                    &mut stream,
                    "restore",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Rejected),
                );
                return Ok(());
            }
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: "restore".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: Some(name.clone()),
                },
            )
            .is_err()
            {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }

            let call = HelperCall::RootfsRestore(id, name.clone());
            match run_helper(config, &call, &json!({}), None) {
                Ok(_) => {
                    let roots_path =
                        PathBuf::from(Item::Snapshot(&name).path(id)).join("roots.json");
                    if roots_path.exists() {
                        match fs::read_to_string(&roots_path)
                            .map_err(|e| format!("read snapshot roots.json: {e}"))
                            .and_then(|raw| {
                                serde_json::from_str::<Vec<String>>(&raw)
                                    .map_err(|e| format!("parse snapshot roots.json: {e}"))
                            })
                            .and_then(|roots| {
                                sbx.spec.roots = roots;
                                write_spec(id, &sbx.spec)
                                    .map_err(|e| format!("write restored spec: {e}"))
                            }) {
                            Ok(()) => {}
                            Err(msg) => {
                                let _ = write_json_frame(
                                    &mut stream,
                                    &json!({"version": 1, "result": "failed", "step": "restore", "message": msg}),
                                );
                                return Ok(());
                            }
                        }
                    }
                    let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "ok"}));
                }
                Err(msg) => {
                    let _ = write_json_frame(
                        &mut stream,
                        &json!({"version": 1, "result": "failed", "step": "restore", "message": msg}),
                    );
                }
            }
        }

        Request::SnapshotDelete { id, name } => {
            handle_simple_rootfs_op(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                Op::Prune,
                "snapshot-delete",
                Some(name.clone()),
                |_| {
                    (
                        HelperCall::RootfsSnapshotDelete(id, name.clone()),
                        json!({}),
                    )
                },
                &mut stream,
            )
            .await?;
        }

        Request::CacheClear(id) => {
            handle_simple_rootfs_op(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                Op::CacheClear,
                "cache-clear",
                None,
                |_| (HelperCall::RootfsCacheClear(id), json!({})),
                &mut stream,
            )
            .await?;
        }

        Request::Share { id, grants } => {
            let Some(_lock) =
                FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
                    .map_err(|e| format!("lock {id}: {e}"))?
            else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "share",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
                send_simple_audited(
                    config,
                    &mut stream,
                    "share",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::NotFound),
                );
                return Ok(());
            };
            let obs = systemd.observe_unit(&unit(id)).await;
            let phase = observe_phase(true, obs.unit_state());
            let rec = sbx.authz_record(phase);
            if rank_of(&authz_pol, &peer, &rec) != 3 {
                send_simple_audited(
                    config,
                    &mut stream,
                    "share",
                    Some(id),
                    &peer,
                    cred.pid,
                    WireResult::Decided(Response::Denied),
                );
                return Ok(());
            }
            let mut guest_users = BTreeMap::new();
            if let Some(raw_grants) = raw_req.get("grants").and_then(Value::as_array) {
                for entry in raw_grants {
                    if let Ok(parsed_grant) = aos_sandbox_core::wire::parse_grant_json(entry)
                        && let Some(guest) = entry.get("guestUser").and_then(Value::as_str)
                    {
                        if !(aos_sandbox_core::text::valid_name(guest)
                            || aos_sandbox_core::text::parse_number(guest).is_some())
                        {
                            send_simple_audited(
                                config,
                                &mut stream,
                                "share",
                                Some(id),
                                &peer,
                                cred.pid,
                                WireResult::Invalid,
                            );
                            return Ok(());
                        }
                        guest_users.insert(parsed_grant.subject, guest.to_string());
                    }
                }
            }
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: "share".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid: cred.pid,
                    result: WireResult::Decided(Response::Ok),
                    created: None,
                    detail: None,
                },
            )
            .is_err()
            {
                let _ =
                    write_json_frame(&mut stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }
            if let Err(err) = write_access_with_mappings(id, &grants, &guest_users) {
                let _ = write_json_frame(
                    &mut stream,
                    &json!({"version": 1, "result": "failed", "step": "share", "message": err.to_string()}),
                );
            } else {
                let _ = write_json_frame(&mut stream, &json!({"version": 1, "result": "ok"}));
            }
        }

        Request::Configure { id, spec } => {
            let dry_run = raw_req
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let config_modules = match parse_config_modules(raw_req.get("config_modules")) {
                Ok(mods) => mods,
                Err(_) => {
                    send_simple_audited(
                        config,
                        &mut stream,
                        "configure",
                        Some(id),
                        &peer,
                        cred.pid,
                        WireResult::Invalid,
                    );
                    return Ok(());
                }
            };
            handle_configure(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                spec,
                config_modules,
                dry_run,
                &mut stream,
            )
            .await?;
        }

        Request::Roots { id, add, remove } => {
            handle_roots(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                add,
                remove,
                &mut stream,
            )
            .await?;
        }

        Request::Attach {
            id,
            attachment,
            replace,
        } => {
            let refresh = raw_req
                .get("refresh")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            handle_attach(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                attachment,
                replace,
                refresh,
                &mut stream,
            )
            .await?;
        }

        Request::Detach { id, name } => {
            handle_detach(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                name,
                &mut stream,
            )
            .await?;
        }

        Request::Export { id, name, subpath } => {
            if let Some(terrane_req) = raw_req.get("terrane") {
                handle_export_terrane(
                    config,
                    systemd,
                    &policy,
                    &peer,
                    cred.pid,
                    id,
                    subpath,
                    terrane_req,
                    &mut stream,
                )
                .await?;
            } else {
                handle_export(
                    config,
                    systemd,
                    &policy,
                    &peer,
                    cred.pid,
                    id,
                    name,
                    subpath,
                    &mut stream,
                )
                .await?;
            }
        }

        Request::ExportDelete { id, name } => {
            handle_export_delete(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                name,
                &mut stream,
            )
            .await?;
        }

        Request::ExportView { id, name } => {
            handle_export_view(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                name,
                &mut stream,
            )
            .await?;
        }

        Request::Allow { id, rule } => {
            handle_net_rule_change(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                rule,
                true,
                &mut stream,
            )
            .await?;
        }

        Request::Deny { id, rule } => {
            handle_net_rule_change(
                config,
                systemd,
                &policy,
                &peer,
                cred.pid,
                id,
                rule,
                false,
                &mut stream,
            )
            .await?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_create(
    config: &DaemonConfig,
    policy: &HostPolicy,
    peer: &Peer,
    peer_home: &str,
    peer_pid: u32,
    spec: Spec,
    grants: Vec<Grant>,
    seed: bool,
    seed_terrane: Option<Value>,
    config_modules: Option<Vec<(String, String)>>,
    dry_run: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock = FileLock::lock_exclusive(Path::new(&aos_sandbox_core::layout::host_lock()))
        .map_err(|e| format!("lock host: {e}"))?;
    let authz_pol = policy.authz_policy();

    if !may_create(&authz_pol, peer) {
        send_simple_audited(
            config,
            stream,
            "create",
            None,
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }

    if dry_run {
        let problems: Vec<Value> = spec.problems().iter().map(|p| p.to_json()).collect();
        let refusals: Vec<Value> = policy
            .refusals(peer_home, is_admin(&authz_pol, peer), &spec)
            .iter()
            .map(|r| r.to_json())
            .collect();
        let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;
        let mut conflicts = Vec::new();
        if existing
            .values()
            .any(|s| s.meta.owner == peer.uid && s.spec.name == spec.name)
        {
            conflicts.push(json!("nameInUse"));
        }
        if !references_valid(&existing, peer.uid, &spec) {
            conflicts.push(json!("missingReference"));
        }
        let mut exhausted = Vec::new();
        let next_slot = allocate_free_slot(&existing, policy.capacity);
        if next_slot.is_none() {
            exhausted.push(json!("capacityFull"));
        }
        if !admit(
            policy,
            &existing_summaries(&existing),
            peer.uid,
            spec.limits.disk,
        ) {
            exhausted.push(json!("quotaOrUserLimit"));
        }
        let would_admit = problems.is_empty()
            && refusals.is_empty()
            && conflicts.is_empty()
            && exhausted.is_empty();
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "create".to_string(),
                sandbox: None,
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Decided(Response::Ok),
                created: None,
                detail: Some("dry-run".to_string()),
            },
            json!({
                "version": 1,
                "result": "ok",
                "dry_run": true,
                "would_admit": would_admit,
                "slot": next_slot,
                "problems": problems,
                "refusals": refusals,
                "conflicts": conflicts,
                "exhausted": exhausted,
                "effective_limits": {
                    "memory": spec.limits.memory,
                    "cpu": spec.limits.cpu,
                    "tasks": spec.limits.tasks,
                    "disk": spec.limits.disk,
                },
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let problems = spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "create".to_string(),
                sandbox: None,
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let refusals = policy.refusals(peer_home, is_admin(&authz_pol, peer), &spec);
    if !refusals.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "create".to_string(),
                sandbox: None,
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;
    if existing
        .values()
        .any(|s| s.meta.owner == peer.uid && s.spec.name == spec.name)
    {
        send_simple_audited(
            config,
            stream,
            "create",
            None,
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if !references_valid(&existing, peer.uid, &spec) {
        send_simple_audited(
            config,
            stream,
            "create",
            None,
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    let summaries = existing_summaries(&existing);
    let Some(slot) = allocate_free_slot(&existing, policy.capacity) else {
        send_simple_audited(
            config,
            stream,
            "create",
            None,
            peer,
            peer_pid,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    };
    if !admit(policy, &summaries, peer.uid, spec.limits.disk) {
        send_simple_audited(
            config,
            stream,
            "create",
            None,
            peer,
            peer_pid,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    }

    let peeked_id = match peek_next_id() {
        Ok(id) => id,
        Err(_) => {
            send_simple_audited(
                config,
                stream,
                "create",
                None,
                peer,
                peer_pid,
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    };

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "create".to_string(),
            sandbox: None,
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: Some(peeked_id),
            detail: Some(spec.name.clone()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let fresh_id = match take_next_id() {
        Ok(id) => id,
        Err(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "exhausted"}));
            return Ok(());
        }
    };

    let proj = project_id(policy.project_base, slot);
    let job = json!({
        "slot": slot,
        "project": proj,
        "quota": spec.limits.disk,
    });
    if let Err(msg) = run_helper(config, &HelperCall::RootfsCreate(fresh_id), &job, None) {
        let _ = run_helper(
            config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "create", "message": msg}),
        );
        return Ok(());
    }

    // Host sandbox creation metadata timestamp (not Crucible simulation state).
    #[allow(clippy::disallowed_methods)]
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let meta = Meta {
        id: fresh_id,
        owner: peer.uid,
        slot,
        created,
    };

    if let Err(err) = write_meta(&meta)
        .and_then(|()| write_spec(fresh_id, &spec))
        .and_then(|()| write_access(fresh_id, &grants))
        .and_then(|()| match &config_modules {
            Some(mods) => write_config_modules(fresh_id, mods),
            None => Ok(()),
        })
    {
        let _ = run_helper(
            config,
            &HelperCall::RootfsDestroy(fresh_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "write", "message": err.to_string()}),
        );
        return Ok(());
    }

    if seed {
        // Reply ok before streaming the Terrane seed pack on the same connection (`Wire.lean`).
        write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        )
        .map_err(|e| format!("send seed ack: {e}"))?;

        let seed_job = json!({"user": spec.user, "group": spec.group});
        let call = HelperCall::TreeSeed(fresh_id);
        if let Err(msg) = run_helper_with_stdin_stream(config, &call, &seed_job, stream) {
            let _ = run_helper(
                config,
                &HelperCall::RootfsDestroy(fresh_id),
                &json!({"project": proj}),
                None,
            );
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
            );
            return Ok(());
        }
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        );
    } else if let Some(st) = seed_terrane {
        let terrane_ref = st
            .get("ref")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let terrane_domain = st
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_string();
        let allowed = policy.terrane.enabled
            && !policy.terrane.store.is_empty()
            && aos_sandbox_core::spec::valid_terrane_ref(&terrane_ref)
            && aos_sandbox_core::spec::valid_terrane_domain(&terrane_domain)
            && (policy.terrane.domains.is_empty()
                || policy.terrane.domains.iter().any(|d| d == &terrane_domain));
        if !allowed {
            let _ = run_helper(
                config,
                &HelperCall::RootfsDestroy(fresh_id),
                &json!({"project": proj}),
                None,
            );
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "refused",
                    "refusals": [{"refusal": "attachment", "subject": "seed-terrane"}],
                }),
            );
            return Ok(());
        }
        let work_dir = PathBuf::from(Item::Work.path(fresh_id));
        let resolved = match resolve_terrane_tree_verified(
            &policy.terrane.store,
            &terrane_domain,
            &terrane_ref,
            "",
            &policy.terrane.issuers,
            true,
        ) {
            Ok(r) => r,
            Err(msg) => {
                let _ = run_helper(
                    config,
                    &HelperCall::RootfsDestroy(fresh_id),
                    &json!({"project": proj}),
                    None,
                );
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
                );
                return Ok(());
            }
        };
        if let Err(msg) = materialize_terrane_tree(&resolved, &work_dir, None) {
            let _ = run_helper(
                config,
                &HelperCall::RootfsDestroy(fresh_id),
                &json!({"project": proj}),
                None,
            );
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "seed", "message": msg}),
            );
            return Ok(());
        }
        lchown_tree_recursive(&work_dir, spec.user, spec.group);
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "ok",
                "sandbox": fresh_id,
                "commit": resolved.commit_hex,
            }),
        );
    } else {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "ok", "sandbox": fresh_id}),
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_fork(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_home: &str,
    peer_pid: u32,
    id: u64,
    name: String,
    from_snapshot: Option<String>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock = FileLock::lock_exclusive(Path::new(&aos_sandbox_core::layout::host_lock()))
        .map_err(|e| format!("lock host: {e}"))?;
    let Some(_sbx_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock sandbox {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(parent) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = parent.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Fork(0)) || !may_create(&authz_pol, peer) {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Fork(0)).is_none() {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    let mut child_spec = parent.spec.clone();
    child_spec.name = name;
    if let Some(snap) = &from_snapshot {
        let snap_dir = PathBuf::from(Item::Snapshot(snap).path(id));
        if !snap_dir.is_dir() {
            send_simple_audited(
                config,
                stream,
                "fork",
                Some(id),
                peer,
                peer_pid,
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        let roots_path = snap_dir.join("roots.json");
        if roots_path.exists()
            && let Ok(raw) = fs::read_to_string(&roots_path)
            && let Ok(roots) = serde_json::from_str::<Vec<String>>(&raw)
        {
            child_spec.roots = roots;
        }
    }
    // Foreign-owner fork strips all owner-bound references (`Attach.fork_foreign`, `Secrets.fork_foreign`).
    if peer.uid != parent.meta.owner {
        child_spec.attachments.clear();
        child_spec.secrets.clear();
        child_spec.sockets.clear();
        for cache in &mut child_spec.caches {
            cache.seed = None;
        }
        child_spec
            .network
            .allow
            .retain(|a| !matches!(a.target, Target::Sandbox(_)));
        child_spec.network.publish.clear();
    }

    let problems = child_spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "fork".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let refusals = policy.refusals(peer_home, is_admin(&authz_pol, peer), &child_spec);
    if !refusals.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "fork".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let existing = list_sandboxes().map_err(|e| format!("list sandboxes: {e}"))?;
    if existing
        .values()
        .any(|s| s.meta.owner == peer.uid && s.spec.name == child_spec.name)
    {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    let Some(slot) = allocate_free_slot(&existing, policy.capacity) else {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    };
    if !admit(
        policy,
        &existing_summaries(&existing),
        peer.uid,
        child_spec.limits.disk,
    ) {
        send_simple_audited(
            config,
            stream,
            "fork",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Exhausted),
        );
        return Ok(());
    }

    let peeked_child_id = match peek_next_id() {
        Ok(cid) => cid,
        Err(_) => {
            send_simple_audited(
                config,
                stream,
                "fork",
                Some(id),
                peer,
                peer_pid,
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    };

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "fork".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: Some(peeked_child_id),
            detail: Some(child_spec.name.clone()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let child_id = match take_next_id() {
        Ok(cid) => cid,
        Err(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "exhausted"}));
            return Ok(());
        }
    };

    let proj = project_id(policy.project_base, slot);
    let mut job_map = Map::new();
    job_map.insert("slot".to_string(), json!(slot));
    job_map.insert("project".to_string(), json!(proj));
    job_map.insert("quota".to_string(), json!(child_spec.limits.disk));
    if let Some(snap) = &from_snapshot {
        job_map.insert("fromSnapshot".to_string(), json!(snap));
    }
    let job = Value::Object(job_map);
    if let Err(msg) = run_helper(
        config,
        &HelperCall::RootfsFork {
            parent: id,
            child: child_id,
        },
        &job,
        None,
    ) {
        let _ = run_helper(
            config,
            &HelperCall::RootfsDestroy(child_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "fork", "message": msg}),
        );
        return Ok(());
    }

    // Host sandbox creation metadata timestamp (not Crucible simulation state).
    #[allow(clippy::disallowed_methods)]
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let meta = Meta {
        id: child_id,
        owner: peer.uid,
        slot,
        created,
    };

    if let Err(err) = write_meta(&meta)
        .and_then(|()| write_spec(child_id, &child_spec))
        .and_then(|()| write_access(child_id, &[]))
        .and_then(|()| {
            if peer.uid == parent.meta.owner {
                copy_config_modules(id, child_id)
            } else {
                Ok(())
            }
        })
    {
        let _ = run_helper(
            config,
            &HelperCall::RootfsDestroy(child_id),
            &json!({"project": proj}),
            None,
        );
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "write", "message": err.to_string()}),
        );
        return Ok(());
    }

    let _ = write_json_frame(
        stream,
        &json!({"version": 1, "result": "ok", "sandbox": child_id}),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_start(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    supplied_secrets: BTreeMap<String, Vec<u8>>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "start",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "start",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Start) {
        send_simple_audited(
            config,
            stream,
            "start",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Start).is_none() {
        send_simple_audited(
            config,
            stream,
            "start",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    let problems = sbx.spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "start".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    // Re-check policy against the sandbox's OWNER (`HostPolicy.lean`).
    let (owner_home, owner_gid, owner_groups) =
        lookup_user(sbx.meta.owner).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = Peer {
        uid: sbx.meta.owner,
        groups: owner_groups.clone(),
    };
    let refusals = policy.refusals(&owner_home, is_admin(&authz_pol, &owner_peer), &sbx.spec);
    if !refusals.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "start".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if !references_valid(&all, sbx.meta.owner, &sbx.spec) {
        send_simple_audited(
            config,
            stream,
            "start",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    let detail = if sbx.spec.secrets.is_empty() {
        None
    } else {
        Some(
            sbx.spec
                .secrets
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(","),
        )
    };
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "start".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    // Strict Activation.startSteps order: rootfs -> net -> store -> binds -> publish -> unit.
    let start_res = start_sandbox_resources(
        config,
        systemd,
        policy,
        &sbx,
        &all,
        &owner_home,
        owner_gid,
        &owner_groups,
        &supplied_secrets,
    )
    .await;

    match start_res {
        Ok(()) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err((step, message)) => {
            let _ = stop_sandbox_resources(config, systemd, Some(policy), id).await;
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": step, "message": message}),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn start_sandbox_resources(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
    owner_home: &str,
    owner_gid: u32,
    owner_groups: &[u32],
    supplied_secrets: &BTreeMap<String, Vec<u8>>,
) -> Result<(), (&'static str, String)> {
    let id = sbx.meta.id;

    // 1. rootfs — open cache seeds as the sandbox owner beneath `attachRoots`
    //    using `openat2(RESOLVE_BENEATH)` and pass the opened directory FDs to `aos-sbx-rootfs`.
    let mut seed_fds: Vec<OwnedFd> = Vec::new();
    let mut caches_json: Vec<Value> = Vec::with_capacity(sbx.spec.caches.len());
    for c in &sbx.spec.caches {
        let mut m = Map::new();
        m.insert("path".to_string(), json!(c.path));
        if let Some(seed) = &c.seed {
            let fd = open_under_allowed_roots_as_user(
                &policy.attach_roots,
                owner_home,
                seed,
                sbx.meta.owner,
                owner_gid,
                owner_groups,
                true,
            )
            .map_err(|e| ("rootfs", format!("open cache seed `{seed}`: {e}")))?;
            let child_fd = 4 + seed_fds.len();
            seed_fds.push(fd);
            m.insert("seedFd".to_string(), json!(child_fd));
        }
        caches_json.push(Value::Object(m));
    }
    let rootfs_job = json!({
        "slot": sbx.meta.slot,
        "uidBase": policy.uid_base,
        "base": sbx.spec.base,
        "init": policy.init,
        "user": sbx.spec.user,
        "group": sbx.spec.group,
        "caches": caches_json,
    });
    let raw_seed_fds: Vec<i32> = seed_fds.iter().map(AsRawFd::as_raw_fd).collect();
    run_helper_with_extra_fds(
        config,
        &HelperCall::RootfsUp(id),
        &rootfs_job,
        None,
        &raw_seed_fds,
    )
    .map_err(|m| ("rootfs", m))?;
    drop(seed_fds);

    // 2. net (`resolv.conf` + `aos-sbx-net up`)
    let resolv_content = if sbx.spec.network.dns {
        format!("nameserver {}\n", format_dotted(policy.gateway()))
    } else {
        String::new()
    };
    atomic_write_file(
        Path::new(&Runtime::ResolvConf.path(id)),
        resolv_content.as_bytes(),
        0o644,
    )
    .map_err(|e| ("net", format!("write resolv.conf: {e}")))?;

    if helper_exists(config, "aos-sbx-net") {
        run_net_up_helper(config, policy, sbx, all).map_err(|m| ("net", m))?;
    } else {
        create_isolated_empty_netns(id)
            .map_err(|e| ("net", format!("create isolated netns: {e}")))?;
    }

    // 3. store (`aos-sbx-store sync`)
    if helper_exists(config, "aos-sbx-store") {
        run_store_sync_helper(config, policy, sbx).map_err(|m| ("store", m))?;
    } else if !sbx.spec.roots.is_empty() {
        return Err(("store", "aos-sbx-store helper not installed".to_string()));
    }

    // 4. binds (`aos-sbx-bind sync`)
    if helper_exists(config, "aos-sbx-bind") {
        run_bind_sync_helper(config, policy, sbx).map_err(|m| ("binds", m))?;
    } else if !sbx.spec.attachments.is_empty() {
        return Err(("binds", "aos-sbx-bind helper not installed".to_string()));
    }

    // 5. publish units (bound BEFORE sandbox unit starts so conflicts fail early)
    for (idx, pub_port) in sbx.spec.network.publish.iter().enumerate() {
        let base_name = publish_unit(id, idx);
        let sock_unit = format!("{base_name}.socket");
        let svc_unit = format!("{base_name}.service");
        let listen_addr = format!(
            "{}:{}",
            format_dotted(pub_port.host_address),
            pub_port.host_port
        );
        let target_addr = format!("127.0.0.1:{}", pub_port.sandbox_port);
        let ns_path = netns(id);

        systemd
            .start_transient_socket_proxy(
                &sock_unit,
                &svc_unit,
                &format!("AOS sandbox {id} published port {idx}"),
                &listen_addr,
                None,
                &format!("AOS sandbox {id} publish proxy {idx}"),
                SLICE,
                &config.socket_proxyd_bin,
                vec![config.socket_proxyd_bin.clone(), target_addr],
                vec![(
                    "NetworkNamespacePath".to_string(),
                    zbus::zvariant::Value::from(ns_path),
                )],
            )
            .await
            .map_err(|e| ("publish", e))?;
    }

    // 6. unit: stage secrets -> start sockets -> start sandbox -> unstage secrets
    stage_secrets(
        policy,
        sbx,
        owner_home,
        owner_gid,
        owner_groups,
        supplied_secrets,
    )
    .map_err(|e| ("stage", e))?;

    // Start forwarded Unix socket proxies (running as the sandbox owner).
    if !sbx.spec.sockets.is_empty() {
        let sockets_dir = Runtime::Sockets.path(id);
        fs::create_dir_all(&sockets_dir)
            .map_err(|e| ("sockets", format!("mkdir sockets dir: {e}")))?;
        let _ = fs::set_permissions(&sockets_dir, fs::Permissions::from_mode(0o755));
        for sock in &sbx.spec.sockets {
            // Verify the socket's parent directory beneath `socketRoots` as the sandbox owner
            // using `openat2(RESOLVE_BENEATH)` before spawning `systemd-socket-proxyd`.
            let parent_dir = Path::new(&sock.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    (
                        "sockets",
                        format!("socket `{}` has no parent dir", sock.path),
                    )
                })?;
            let _parent_fd = open_under_allowed_roots_as_user(
                &policy.socket_roots,
                owner_home,
                &parent_dir,
                sbx.meta.owner,
                owner_gid,
                owner_groups,
                true,
            )
            .map_err(|e| {
                (
                    "sockets",
                    format!("verify socket `{}` under socketRoots: {e}", sock.path),
                )
            })?;

            let base_name = socket_unit(id, &sock.name);
            let sock_unit = format!("{base_name}.socket");
            let svc_unit = format!("{base_name}.service");
            let listen_path = Runtime::Socket(&sock.name).path(id);
            let _ = fs::remove_file(&listen_path);

            let mut proxy_props = vec![
                (
                    "User".to_string(),
                    zbus::zvariant::Value::from(sbx.meta.owner.to_string()),
                ),
                (
                    "Group".to_string(),
                    zbus::zvariant::Value::from(owner_gid.to_string()),
                ),
            ];
            if !owner_groups.is_empty() {
                let supp: Vec<String> = owner_groups.iter().map(u32::to_string).collect();
                proxy_props.push((
                    "SupplementaryGroups".to_string(),
                    zbus::zvariant::Value::from(supp),
                ));
            }

            systemd
                .start_transient_socket_proxy(
                    &sock_unit,
                    &svc_unit,
                    &format!("AOS sandbox {id} forwarded socket {}", sock.name),
                    &listen_path,
                    Some(0o666),
                    &format!("AOS sandbox {id} forwarded socket proxy {}", sock.name),
                    SLICE,
                    &config.socket_proxyd_bin,
                    vec![config.socket_proxyd_bin.clone(), sock.path.clone()],
                    proxy_props,
                )
                .await
                .map_err(|e| ("sockets", e))?;
        }
    }

    // Bind `exec.sock` (`SOCK_SEQPACKET`, mode 0600) and pass listener FD to PID 1 via systemd.
    let exec_sock_fd = bind_seqpacket_socket(Path::new(&Runtime::ExecSocket.path(id)))
        .map_err(|e| ("unit", format!("bind exec.sock: {e}")))?;

    let host = UnitHost {
        id,
        slot: sbx.meta.slot,
        uid_base: policy.uid_base,
        init: policy.init.clone(),
    };
    let config_bind_ro = if list_config_modules(id).is_empty() {
        None
    } else {
        Some(format!("{}:/run/host/config", Item::Config.path(id)))
    };
    let start_unit_res = systemd
        .start_sandbox_unit(
            &host,
            &sbx.spec,
            &config.nspawn_bin,
            exec_sock_fd,
            config_bind_ro.as_deref(),
        )
        .await;
    // Always unstage secrets immediately once the unit starts or fails.
    unstage_secrets(id);
    start_unit_res.map_err(|e| ("unit", e))?;

    Ok(())
}

async fn stop_sandbox_resources(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: Option<&HostPolicy>,
    id: u64,
) -> Result<(), (&'static str, String)> {
    // 1. unit: thaw -> stop sandbox -> stop sockets -> stop proxy -> unstage
    let u = unit(id);
    let _ = systemd.thaw_unit(&u).await;
    let _ = systemd.stop_unit(&u).await;

    if let Ok(units) = systemd
        .list_units_matching(&format!("aos-sandbox-{id}-sock-*"))
        .await
    {
        for name in units {
            let _ = systemd.stop_unit(&name).await;
        }
    }
    unstage_secrets(id);

    // 2. publish
    if let Ok(units) = systemd
        .list_units_matching(&format!("aos-sandbox-{id}-pub-*"))
        .await
    {
        for name in units {
            let _ = systemd.stop_unit(&name).await;
        }
    }

    // 3. binds
    if helper_exists(config, "aos-sbx-bind") {
        let _ = run_helper(config, &HelperCall::BindDown(id), &json!({}), None);
    }

    // 4. store
    if helper_exists(config, "aos-sbx-store") {
        let _ = run_helper(config, &HelperCall::StoreDown(id), &json!({}), None);
    }

    // 5. net
    if helper_exists(config, "aos-sbx-net")
        && let Some(pol) = policy
    {
        let slot = load_sandbox(id).ok().flatten().map_or(0, |s| s.meta.slot);
        let script = fw_remove(pol.subnet, id);
        let job = json!({
            "address": format_dotted(pol.address(slot as u32)),
            "script": script,
        });
        let _ = run_helper(config, &HelperCall::NetDown(id), &job, None);
    }
    let _ = unmount_and_remove_netns(id);

    // 6. rootfs
    let _ = run_helper(config, &HelperCall::RootfsDown(id), &json!({}), None);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_freeze_thaw(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    freeze: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if freeze { "freeze" } else { "thaw" };
    let op = if freeze { Op::Freeze } else { Op::Thaw };
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, op) {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, op).is_none() {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: verb.to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let res = if freeze {
        systemd.freeze_unit(&unit(id)).await
    } else {
        systemd.thaw_unit(&unit(id)).await
    };
    match res {
        Ok(()) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": verb, "message": msg}),
            );
        }
    }
    Ok(())
}

async fn handle_remove(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock = FileLock::lock_exclusive(Path::new(&aos_sandbox_core::layout::host_lock()))
        .map_err(|e| format!("lock host: {e}"))?;
    let Some(_sbx_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "remove",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "remove",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Remove) {
        send_simple_audited(
            config,
            stream,
            "remove",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Remove).is_none() {
        send_simple_audited(
            config,
            stream,
            "remove",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    // Refuse removing a sandbox whose exports are attached by another live sandbox.
    let all = list_sandboxes().unwrap_or_default();
    let attached_elsewhere = all.iter().any(|(&other_id, other)| {
        other_id != id
            && other.spec.attachments.iter().any(
                |att| matches!(att.source, AttachSource::Export { exporter, .. } if exporter == id),
            )
    });
    if attached_elsewhere {
        send_simple_audited(
            config,
            stream,
            "remove",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "remove".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let proj = project_id(policy.project_base, sbx.meta.slot);
    let _ = stop_sandbox_resources(config, systemd, Some(policy), id).await;
    cleanup_sandbox_views(id);
    match run_helper(
        config,
        &HelperCall::RootfsDestroy(id),
        &json!({"project": proj}),
        None,
    ) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "destroy", "message": msg}),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_exec(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    command: aos_sandbox_core::wire::ExecCommand,
    raw_req: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "exec",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "exec",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Exec) {
        send_simple_audited(
            config,
            stream,
            "exec",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Exec).is_none() {
        if write_audit(
            &config.audit_socket,
            &AuditRecord {
                verb: "exec".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Decided(Response::Rejected),
                created: None,
                detail: None,
            },
        )
        .is_err()
        {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
            return Ok(());
        }
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "rejected", "phase": phase.as_str()}),
        );
        return Ok(());
    }
    if command.argv.is_empty() {
        send_simple_audited(
            config,
            stream,
            "exec",
            Some(id),
            peer,
            peer_pid,
            WireResult::Invalid,
        );
        return Ok(());
    }

    let root_path = PathBuf::from(Runtime::Root.path(id));
    let mut effective_command = command;
    let mut user_name: Option<String> = raw_req
        .get("user_name")
        .and_then(Value::as_str)
        .map(str::to_string);
    if user_name.is_none()
        && effective_command.user.is_none()
        && let Some(mapped) = sbx.mapped_guest_user(peer)
    {
        if let Ok(uid_num) = mapped.parse::<u32>() {
            effective_command.user = Some(uid_num);
        } else {
            user_name = Some(mapped.to_string());
        }
    }
    let group_name = raw_req.get("group_name").and_then(Value::as_str);
    let resolved = match resolve_guest_identity_from_root(
        &root_path,
        &sbx.spec,
        &effective_command,
        user_name.as_deref(),
        group_name,
    ) {
        Ok(res) => res,
        Err(msg) => {
            if write_audit(
                &config.audit_socket,
                &AuditRecord {
                    verb: "exec".to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid,
                    result: WireResult::Invalid,
                    created: None,
                    detail: Some(msg.clone()),
                },
            )
            .is_err()
            {
                let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
                return Ok(());
            }
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "invalid", "message": msg}),
            );
            return Ok(());
        }
    };

    let argv = if raw_req
        .get("login_shell")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        select_login_shell_argv(&resolved.account.shell)
    } else {
        effective_command.argv.clone()
    };

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "exec".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: argv.first().cloned(),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let term = raw_req.get("term").and_then(Value::as_str);
    let mut env_pairs = environment(&sbx.spec, &resolved.account, &effective_command, term);
    let explicit_path = sbx.spec.env.iter().any(|(k, _)| k == "PATH")
        || effective_command.env.iter().any(|(k, _)| k == "PATH");
    if !explicit_path {
        for (k, v) in &mut env_pairs {
            if k == "PATH"
                && let EnvValue::Literal(val) = v
            {
                *val = format!(
                    "/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:{val}"
                );
            }
        }
    }
    let mut insert_default_env = |key: &str, val: String| {
        if !env_pairs.iter().any(|(k, _)| k == key) {
            env_pairs.push((key.to_string(), EnvValue::Literal(val)));
        }
    };
    insert_default_env("AOS_RUNTIME", "container".to_string());
    insert_default_env("AOS_SANDBOX_NAME", sbx.spec.name.clone());
    insert_default_env("AOS_SANDBOX_ID", id.to_string());
    let user_runtime_dir = format!("/run/user/{}", resolved.uid);
    if effective_command.tty || root_path.join(user_runtime_dir.trim_start_matches('/')).is_dir() {
        insert_default_env("XDG_RUNTIME_DIR", user_runtime_dir);
    }

    let env_entries: Vec<Value> = env_pairs
        .into_iter()
        .map(|(k, v)| match v {
            EnvValue::Literal(val) => json!({"name": k, "value": val}),
            EnvValue::Credential(cred) => json!({"name": k, "credential": cred}),
        })
        .collect();

    let session_id = if !effective_command.detach {
        session_registry().record_attached(
            id,
            HostSessionMeta {
                host_uid: peer.uid,
                host_user: lookup_username(peer.uid),
                guest_uid: resolved.uid,
                guest_user: resolved.account.name.clone(),
                tty: effective_command.tty,
                command: argv.join(" "),
                started_at: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs()),
            },
        )
    } else {
        0
    };

    let job = json!({
        "do": "spawn",
        "argv": argv,
        "env": env_entries,
        "cwd": workdir(&sbx.spec, &effective_command),
        "uid": resolved.uid,
        "gid": resolved.gid,
        "groups": resolved.groups,
        "sessionId": session_id,
        "tty": effective_command.tty,
        "rows": raw_req.get("rows").and_then(Value::as_u64).unwrap_or(24),
        "cols": raw_req.get("cols").and_then(Value::as_u64).unwrap_or(80),
        "term": term.unwrap_or("xterm-256color"),
        "detach": effective_command.detach,
        "limit": effective_command.limit,
        "timeout": raw_req.get("timeout").and_then(Value::as_u64),
        "stdoutLimit": raw_req.get("stdout_limit").and_then(Value::as_u64),
        "stderrLimit": raw_req.get("stderr_limit").and_then(Value::as_u64),
    });

    if effective_command.detach {
        match run_helper(
            config,
            &HelperCall::ExecRun(id),
            &job,
            Some(stream.as_raw_fd()),
        ) {
            Ok(stdout) => {
                let job_id = serde_json::from_str::<Value>(&stdout)
                    .ok()
                    .and_then(|v| v.get("job").and_then(Value::as_u64))
                    .unwrap_or(0);
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "ok", "job": job_id}),
                );
            }
            Err(msg) => {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "exec", "message": msg}),
                );
            }
        }
    } else if let Err(msg) = run_helper(
        config,
        &HelperCall::ExecRun(id),
        &job,
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "exec", "message": msg}),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_job(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    job_id: u64,
    action: JobAction,
    raw_req: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "job",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "job",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Job) {
        send_simple_audited(
            config,
            stream,
            "job",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Job).is_none() {
        send_simple_audited(
            config,
            stream,
            "job",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "job".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let init_job = match action {
        JobAction::List => json!({"do": "jobs"}),
        JobAction::Logs => json!({
            "do": "logs",
            "job": job_id,
            "follow": raw_req.get("follow").and_then(Value::as_bool).unwrap_or(false),
        }),
        JobAction::Wait => json!({"do": "wait", "job": job_id}),
        JobAction::Kill(signal) => json!({"do": "kill", "job": job_id, "signal": signal}),
    };

    if let Err(msg) = run_helper(
        config,
        &HelperCall::ExecRun(id),
        &init_job,
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "job", "message": msg}),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_dial(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    port: u32,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "dial",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "dial",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Dial) {
        send_simple_audited(
            config,
            stream,
            "dial",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Dial).is_none() {
        send_simple_audited(
            config,
            stream,
            "dial",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "dial".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some(port.to_string()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    if let Err(msg) = run_helper(
        config,
        &HelperCall::ExecDial(id),
        &json!({"port": port}),
        Some(stream.as_raw_fd()),
    ) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "dial", "message": msg}),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_logs(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    events: bool,
    raw_req: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if events { "events" } else { "logs" };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::View) {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: verb.to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    write_json_frame(stream, &json!({"version": 1, "result": "ok"}))
        .map_err(|e| format!("send logs ok: {e}"))?;
    let job = json!({
        "lines": raw_req.get("lines").and_then(Value::as_u64),
        "since": raw_req.get("since").and_then(Value::as_str),
        "resumeAfter": raw_req.get("resume_after").and_then(Value::as_str),
        "follow": raw_req.get("follow").and_then(Value::as_bool).unwrap_or(false),
        "events": events,
        "auditOnly": raw_req.get("audit_only").and_then(Value::as_bool).unwrap_or(false),
        "json": raw_req.get("json").and_then(Value::as_bool).unwrap_or(false),
        "jsonLines": raw_req.get("json_lines").and_then(Value::as_bool).unwrap_or(false),
    });
    let _ = run_helper(
        config,
        &HelperCall::Logs(id),
        &job,
        Some(stream.as_raw_fd()),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_simple_rootfs_op<F>(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    op: Op,
    verb: &'static str,
    detail: Option<String>,
    build_call: F,
    stream: &mut UnixStream,
) -> Result<(), String>
where
    F: FnOnce(&LoadedSandbox) -> (HelperCall, Value),
{
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, op) {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, op).is_none() {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: verb.to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let (call, job) = build_call(&sbx);
    match run_helper(config, &call, &job, None) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": verb, "message": msg}),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_configure(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    new_spec: Spec,
    config_modules: Option<Vec<(String, String)>>,
    dry_run: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock = FileLock::lock_exclusive(Path::new(&aos_sandbox_core::layout::host_lock()))
        .map_err(|e| format!("lock host: {e}"))?;
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Configure) {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Configure).is_none() {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    if dry_run {
        let problems: Vec<Value> = new_spec.problems().iter().map(|p| p.to_json()).collect();
        let (owner_home, _, owner_groups) = lookup_user(sbx.meta.owner)
            .unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
        let owner_peer = Peer {
            uid: sbx.meta.owner,
            groups: owner_groups,
        };
        let refusals: Vec<Value> = policy
            .refusals(&owner_home, is_admin(&authz_pol, &owner_peer), &new_spec)
            .iter()
            .map(|r| r.to_json())
            .collect();
        let all = list_sandboxes().unwrap_or_default();
        let mut conflicts = Vec::new();
        if new_spec.name != sbx.spec.name
            && all.values().any(|other| {
                other.meta.id != id
                    && other.meta.owner == sbx.meta.owner
                    && other.spec.name == new_spec.name
            })
        {
            conflicts.push(json!("nameInUse"));
        }
        if !references_valid(&all, sbx.meta.owner, &new_spec) {
            conflicts.push(json!("missingReference"));
        }
        let mut exhausted = Vec::new();
        if new_spec.limits.disk > sbx.spec.limits.disk {
            let used_without_self: u64 = all
                .values()
                .filter(|other| other.meta.id != id)
                .map(|other| other.spec.limits.disk)
                .sum();
            if used_without_self.saturating_add(new_spec.limits.disk) > policy.pool {
                exhausted.push(json!("poolExceeded"));
            }
        }
        let would_admit = problems.is_empty()
            && refusals.is_empty()
            && conflicts.is_empty()
            && exhausted.is_empty();
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "configure".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Decided(Response::Ok),
                created: None,
                detail: Some("dry-run".to_string()),
            },
            json!({
                "version": 1,
                "result": "ok",
                "dry_run": true,
                "would_admit": would_admit,
                "problems": problems,
                "refusals": refusals,
                "conflicts": conflicts,
                "exhausted": exhausted,
                "effective_limits": {
                    "memory": new_spec.limits.memory,
                    "cpu": new_spec.limits.cpu,
                    "tasks": new_spec.limits.tasks,
                    "disk": new_spec.limits.disk,
                },
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let problems = new_spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "configure".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let (owner_home, _, owner_groups) =
        lookup_user(sbx.meta.owner).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = Peer {
        uid: sbx.meta.owner,
        groups: owner_groups,
    };
    let refusals = policy.refusals(&owner_home, is_admin(&authz_pol, &owner_peer), &new_spec);
    if !refusals.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "configure".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if new_spec.name != sbx.spec.name
        && all.values().any(|other| {
            other.meta.id != id
                && other.meta.owner == sbx.meta.owner
                && other.spec.name == new_spec.name
        })
    {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }
    if new_spec.limits.disk > sbx.spec.limits.disk {
        let used_without_self: u64 = all
            .values()
            .filter(|other| other.meta.id != id)
            .map(|other| other.spec.limits.disk)
            .sum();
        if used_without_self.saturating_add(new_spec.limits.disk) > policy.pool {
            send_simple_audited(
                config,
                stream,
                "configure",
                Some(id),
                peer,
                peer_pid,
                WireResult::Decided(Response::Exhausted),
            );
            return Ok(());
        }
    }
    if !references_valid(&all, sbx.meta.owner, &new_spec) {
        send_simple_audited(
            config,
            stream,
            "configure",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "configure".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    if new_spec.limits.disk != sbx.spec.limits.disk {
        let proj = project_id(policy.project_base, sbx.meta.slot);
        if let Ok(proj_u32) = u32::try_from(proj)
            && let Err(err) =
                set_project_quota(Path::new(STATE_ROOT), proj_u32, new_spec.limits.disk)
        {
            // Tolerate ENOTTY/EOPNOTSUPP on non-XFS test filesystems while failing on real quota errors.
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
            ) {
                let _ = write_json_frame(
                    stream,
                    &json!({"version": 1, "result": "failed", "step": "quota", "message": err.to_string()}),
                );
                return Ok(());
            }
        }
    }

    if let Err(err) = write_spec(id, &new_spec).and_then(|()| match &config_modules {
        Some(mods) => write_config_modules(id, mods),
        None => Ok(()),
    }) {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "configure", "message": err.to_string()}),
        );
    } else {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_roots(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    add: Vec<String>,
    remove: Vec<String>,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "roots",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(mut sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "roots",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Update) {
        send_simple_audited(
            config,
            stream,
            "roots",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Update).is_none() {
        send_simple_audited(
            config,
            stream,
            "roots",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    for r in add {
        if !sbx.spec.roots.contains(&r) {
            sbx.spec.roots.push(r);
        }
    }
    sbx.spec.roots.retain(|r| !remove.contains(r));

    let problems = sbx.spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "roots".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "roots".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    write_spec(id, &sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if phase.active()
        && let Err(msg) = run_store_sync_helper(config, policy, &sbx)
    {
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "store", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_attach(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    attachment: aos_sandbox_core::spec::Attachment,
    replace: bool,
    refresh: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(mut sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Attach) {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Attach).is_none() {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    if refresh {
        let existing_terrane = sbx.spec.attachments.iter().find(|a| {
            a.name == attachment.name
                && matches!(
                    a.source,
                    aos_sandbox_core::spec::AttachSource::Terrane { .. }
                )
        });
        if existing_terrane.is_none() {
            send_simple_audited(
                config,
                stream,
                "attach",
                Some(id),
                peer,
                peer_pid,
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
        if write_audit(
            &config.audit_socket,
            &AuditRecord {
                verb: "attach".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Decided(Response::Ok),
                created: None,
                detail: Some(format!("refresh:{}", attachment.name)),
            },
        )
        .is_err()
        {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
            return Ok(());
        }
        if phase.active()
            && let Err(msg) = run_bind_sync_helper(config, policy, &sbx)
        {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
            );
            return Ok(());
        }
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        return Ok(());
    }

    let exists = sbx
        .spec
        .attachments
        .iter()
        .any(|a| a.name == attachment.name);
    if exists && !replace {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }
    let prev_spec = sbx.spec.clone();
    sbx.spec.attachments.retain(|a| a.name != attachment.name);
    sbx.spec.attachments.push(attachment);

    let problems = sbx.spec.problems();
    if !problems.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "attach".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let (owner_home, _, owner_groups) =
        lookup_user(sbx.meta.owner).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = Peer {
        uid: sbx.meta.owner,
        groups: owner_groups,
    };
    let refusals = policy.refusals(&owner_home, is_admin(&authz_pol, &owner_peer), &sbx.spec);
    if !refusals.is_empty() {
        let reply = audit_and_reply(
            config,
            AuditRecord {
                verb: "attach".to_string(),
                sandbox: Some(id),
                peer_uid: peer.uid,
                peer_pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
            }),
        );
        let _ = write_json_frame(stream, &reply);
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if !references_valid(&all, sbx.meta.owner, &sbx.spec) {
        send_simple_audited(
            config,
            stream,
            "attach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "attach".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    write_spec(id, &sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if phase.active()
        && let Err(msg) = run_bind_sync_helper(config, policy, &sbx)
    {
        let _ = write_spec(id, &prev_spec);
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_detach(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "detach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(mut sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "detach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Detach) {
        send_simple_audited(
            config,
            stream,
            "detach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Detach).is_none() {
        send_simple_audited(
            config,
            stream,
            "detach",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "detach".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some(name.clone()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let prev_spec = sbx.spec.clone();
    sbx.spec.attachments.retain(|a| a.name != name);
    write_spec(id, &sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    if phase.active()
        && let Err(msg) = run_bind_sync_helper(config, policy, &sbx)
    {
        let _ = write_spec(id, &prev_spec);
        let _ = write_json_frame(
            stream,
            &json!({"version": 1, "result": "failed", "step": "binds", "message": msg}),
        );
        return Ok(());
    }
    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_export(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    name: String,
    subpath: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    handle_simple_rootfs_op(
        config,
        systemd,
        policy,
        peer,
        peer_pid,
        id,
        Op::Export,
        "export",
        Some(name.clone()),
        |_| {
            (
                HelperCall::TreeExport(id, name.clone()),
                json!({"subpath": subpath}),
            )
        },
        stream,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_export_terrane(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    subpath: String,
    terrane_req: &Value,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "export",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "export",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);
    if !may_operate(&authz_pol, peer, &rec, Op::Export) {
        send_simple_audited(
            config,
            stream,
            "export",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Export).is_none() {
        send_simple_audited(
            config,
            stream,
            "export",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    let ref_raw = terrane_req.get("ref").and_then(Value::as_str).unwrap_or("");
    let domain = terrane_req
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("public");
    let message = terrane_req
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("sandbox export");

    if !aos_sandbox_core::spec::valid_terrane_ref(ref_raw)
        || !aos_sandbox_core::spec::valid_terrane_domain(domain)
        || !aos_sandbox_core::spec::valid_subpath(&subpath)
    {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "invalid",
                "problems": [{"problem": "attachmentTerrane", "subject": ref_raw}],
            }),
        );
        return Ok(());
    }

    let allowed = policy.terrane.enabled
        && !policy.terrane.store.is_empty()
        && (policy.terrane.domains.is_empty()
            || policy.terrane.domains.iter().any(|d| d == domain));
    if !allowed {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "refused",
                "refusals": [{"refusal": "attachment", "subject": domain}],
            }),
        );
        return Ok(());
    }

    let mut source_dir = PathBuf::from(Item::Work.path(id));
    if !subpath.is_empty() {
        for seg in subpath.split('/').filter(|s| !s.is_empty()) {
            source_dir.push(seg);
        }
    }
    if !source_dir.is_dir() {
        let _ = write_json_frame(
            stream,
            &json!({
                "version": 1,
                "result": "failed",
                "step": "export",
                "message": format!("export source `{}` is not a directory", source_dir.display()),
            }),
        );
        return Ok(());
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "export".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some(format!("terrane:{domain}:{ref_raw}")),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let author = format!("sandbox:{}:uid:{}", id, peer.uid);
    match publish_dir_to_terrane(
        &policy.terrane.store,
        domain,
        ref_raw,
        &source_dir,
        &author,
        message,
    ) {
        Ok(pub_commit) => {
            let _ = write_json_frame(
                stream,
                &json!({
                    "version": 1,
                    "result": "ok",
                    "commit": pub_commit.commit,
                    "tree": pub_commit.tree,
                    "ref": pub_commit.ref_name,
                    "domain": pub_commit.domain,
                    "seq": pub_commit.seq,
                    "files": pub_commit.files,
                    "bytes": pub_commit.bytes,
                }),
            );
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "export", "message": msg}),
            );
        }
    }
    Ok(())
}

fn lchown_tree_recursive(root: &Path, uid: u32, gid: u32) {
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

#[allow(clippy::too_many_arguments)]
async fn handle_export_delete(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let _host_lock = FileLock::lock_exclusive(Path::new(&aos_sandbox_core::layout::host_lock()))
        .map_err(|e| format!("lock host: {e}"))?;
    let Some(_sbx_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "export-delete",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "export-delete",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Prune) {
        send_simple_audited(
            config,
            stream,
            "export-delete",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Prune).is_none() {
        send_simple_audited(
            config,
            stream,
            "export-delete",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    let in_use = all.values().any(|other| {
        other.spec.attachments.iter().any(|att| {
            matches!(
                &att.source,
                AttachSource::Export { exporter, name: exp_name }
                    if *exporter == id && exp_name == &name
            )
        })
    });
    if in_use {
        send_simple_audited(
            config,
            stream,
            "export-delete",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Conflict),
        );
        return Ok(());
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "export-delete".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some(name.clone()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    match run_helper(
        config,
        &HelperCall::TreeExportDelete(id, name),
        &json!({}),
        None,
    ) {
        Ok(_) => {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "export-delete", "message": msg}),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_export_view(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    name: String,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            "export-view",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            "export-view",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::View) {
        send_simple_audited(
            config,
            stream,
            "export-view",
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: "export-view".to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: Some(name.clone()),
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let job = json!({
        "owner": sbx.meta.owner,
        "slot": sbx.meta.slot,
        "uidBase": policy.uid_base,
    });
    match run_helper(config, &HelperCall::TreeView(id, name), &job, None) {
        Ok(path) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "ok", "path": path.trim()}),
            );
        }
        Err(msg) => {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "export-view", "message": msg}),
            );
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_net_rule_change(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    peer: &Peer,
    peer_pid: u32,
    id: u64,
    rule: aos_sandbox_core::spec::Allow,
    is_allow: bool,
    stream: &mut UnixStream,
) -> Result<(), String> {
    let verb = if is_allow { "allow" } else { "deny" };
    let Some(_lock) = FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
        .map_err(|e| format!("lock {id}: {e}"))?
    else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let authz_pol = policy.authz_policy();

    let Some(mut sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::NotFound),
        );
        return Ok(());
    };
    let obs = systemd.observe_unit(&unit(id)).await;
    let phase = observe_phase(true, obs.unit_state());
    let rec = sbx.authz_record(phase);

    if !may_operate(&authz_pol, peer, &rec, Op::Rules) {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Denied),
        );
        return Ok(());
    }
    if next(phase, Op::Rules).is_none() {
        send_simple_audited(
            config,
            stream,
            verb,
            Some(id),
            peer,
            peer_pid,
            WireResult::Decided(Response::Rejected),
        );
        return Ok(());
    }

    if is_allow {
        if !sbx.spec.network.allow.contains(&rule) {
            sbx.spec.network.allow.push(rule);
        }
        let problems = sbx.spec.problems();
        if !problems.is_empty() {
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: verb.to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid,
                    result: WireResult::Invalid,
                    created: None,
                    detail: None,
                },
                json!({
                    "version": 1,
                    "result": "invalid",
                    "problems": problems.iter().map(|p| p.to_json()).collect::<Vec<_>>(),
                }),
            );
            let _ = write_json_frame(stream, &reply);
            return Ok(());
        }
        let (owner_home, _, owner_groups) = lookup_user(sbx.meta.owner)
            .unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
        let owner_peer = Peer {
            uid: sbx.meta.owner,
            groups: owner_groups,
        };
        let refusals = policy.refusals(&owner_home, is_admin(&authz_pol, &owner_peer), &sbx.spec);
        if !refusals.is_empty() {
            let reply = audit_and_reply(
                config,
                AuditRecord {
                    verb: verb.to_string(),
                    sandbox: Some(id),
                    peer_uid: peer.uid,
                    peer_pid,
                    result: WireResult::Refused,
                    created: None,
                    detail: None,
                },
                json!({
                    "version": 1,
                    "result": "refused",
                    "refusals": refusals.iter().map(|r| r.to_json()).collect::<Vec<_>>(),
                }),
            );
            let _ = write_json_frame(stream, &reply);
            return Ok(());
        }
        let all = list_sandboxes().unwrap_or_default();
        if !references_valid(&all, sbx.meta.owner, &sbx.spec) {
            send_simple_audited(
                config,
                stream,
                verb,
                Some(id),
                peer,
                peer_pid,
                WireResult::Decided(Response::NotFound),
            );
            return Ok(());
        }
    } else {
        sbx.spec.network.allow.retain(|r| r != &rule);
    }

    if write_audit(
        &config.audit_socket,
        &AuditRecord {
            verb: verb.to_string(),
            sandbox: Some(id),
            peer_uid: peer.uid,
            peer_pid,
            result: WireResult::Decided(Response::Ok),
            created: None,
            detail: None,
        },
    )
    .is_err()
    {
        let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
        return Ok(());
    }

    let all = list_sandboxes().unwrap_or_default();
    if is_allow {
        // Widening (`Net.widen`): disk first, then firewall.
        write_spec(id, &sbx.spec).map_err(|e| format!("write spec: {e}"))?;
        if phase.active()
            && let Err(msg) = run_net_rules_helper(config, policy, &sbx, &all)
        {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "net", "message": msg}),
            );
            return Ok(());
        }
    } else {
        // Narrowing (`Net.narrow`): firewall first, then disk.
        if phase.active()
            && let Err(msg) = run_net_rules_helper(config, policy, &sbx, &all)
        {
            let _ = write_json_frame(
                stream,
                &json!({"version": 1, "result": "failed", "step": "net", "message": msg}),
            );
            return Ok(());
        }
        write_spec(id, &sbx.spec).map_err(|e| format!("write spec: {e}"))?;
    }

    let _ = write_json_frame(stream, &json!({"version": 1, "result": "ok"}));
    Ok(())
}

fn references_valid(existing: &BTreeMap<u64, LoadedSandbox>, owner: u32, spec: &Spec) -> bool {
    for att in &spec.attachments {
        if let AttachSource::Export { exporter, name } = &att.source {
            let Some(exp_sbx) = existing.get(exporter) else {
                return false;
            };
            if exp_sbx.meta.owner != owner {
                return false;
            }
            if !Path::new(&Item::Exported(name).path(*exporter)).is_dir() {
                return false;
            }
        }
    }
    for allow in &spec.network.allow {
        if let Target::Sandbox(target_id) = allow.target {
            let Some(peer_sbx) = existing.get(&target_id) else {
                return false;
            };
            if peer_sbx.meta.owner != owner {
                return false;
            }
        }
    }
    true
}

fn same_owner_peers(
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> BTreeMap<u64, u32> {
    all.iter()
        .filter(|(_, other)| other.meta.owner == sbx.meta.owner)
        .map(|(&pid, other)| (pid, policy.address(other.meta.slot as u32)))
        .collect()
}

fn run_net_up_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> Result<(), String> {
    let id = sbx.meta.id;
    let addr = policy.address(sbx.meta.slot as u32);
    let gw = policy.gateway();
    let peers = same_owner_peers(policy, sbx, all);
    let forward = egress(addr, &peers, &sbx.spec.network);
    let host = host_in(addr, gw, &sbx.spec.network);
    let script = fw_install(policy.subnet, id, &forward, &host);

    let job = json!({
        "address": format_dotted(addr),
        "gateway": format_dotted(gw),
        "script": script,
    });
    run_helper(config, &HelperCall::NetUp(id), &job, None).map(|_| ())
}

fn run_net_rules_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
) -> Result<(), String> {
    if !helper_exists(config, "aos-sbx-net") {
        return Ok(());
    }
    let id = sbx.meta.id;
    let addr = policy.address(sbx.meta.slot as u32);
    let gw = policy.gateway();
    let peers = same_owner_peers(policy, sbx, all);
    let forward = egress(addr, &peers, &sbx.spec.network);
    let host = host_in(addr, gw, &sbx.spec.network);
    let script = fw_install(policy.subnet, id, &forward, &host);

    let job = json!({
        "address": format_dotted(addr),
        "script": script,
    });
    run_helper(config, &HelperCall::NetRules(id), &job, None).map(|_| ())
}

fn run_store_sync_helper(
    config: &DaemonConfig,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
) -> Result<(), String> {
    if !helper_exists(config, "aos-sbx-store") {
        return Ok(());
    }
    let job = json!({
        "desired": sbx.spec.roots,
        "init": policy.init,
        "base": sbx.spec.base,
        "slot": sbx.meta.slot,
        "uidBase": policy.uid_base,
    });
    run_helper(config, &HelperCall::StoreSync(sbx.meta.id), &job, None).map(|_| ())
}

fn run_bind_sync_helper(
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

fn stage_secrets(
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    owner_home: &str,
    owner_gid: u32,
    owner_groups: &[u32],
    supplied: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    let id = sbx.meta.id;
    let dir = PathBuf::from(Runtime::Secrets.path(id));
    let _ = fs::remove_dir_all(&dir);
    if sbx.spec.secrets.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(&dir).map_err(|e| format!("mkdir secrets: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod secrets: {e}"))?;

    for secret in &sbx.spec.secrets {
        let bytes = match &secret.source {
            SecretSource::Supplied => supplied
                .get(&secret.name)
                .cloned()
                .ok_or_else(|| format!("missing supplied secret `{}`", secret.name))?,
            SecretSource::File(path) => read_file_as_owner(
                &policy.secret_roots,
                owner_home,
                path,
                sbx.meta.owner,
                owner_gid,
                owner_groups,
            )
            .map_err(|e| format!("read secret `{}`: {e}", secret.name))?,
        };
        if bytes.len() > aos_sandbox_core::spec::MAX_SECRET_BYTES {
            return Err(format!("secret `{}` exceeds size limit", secret.name));
        }
        atomic_write_file(
            Path::new(&Runtime::Secret(&secret.name).path(id)),
            &bytes,
            0o400,
        )
        .map_err(|e| format!("stage secret `{}`: {e}", secret.name))?;
    }
    Ok(())
}

fn unstage_secrets(id: u64) {
    let dir = PathBuf::from(Runtime::Secrets.path(id));
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
}

fn read_file_as_owner(
    secret_roots: &[aos_sandbox_core::host_policy::Root],
    owner_home: &str,
    path: &str,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> io::Result<Vec<u8>> {
    let fd =
        open_under_allowed_roots_as_user(secret_roots, owner_home, path, uid, gid, groups, false)?;
    let file = fs::File::from(fd);
    let max_bytes = aos_sandbox_core::spec::MAX_SECRET_BYTES;
    let mut data = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(file, (max_bytes + 1) as u64), &mut data)?;
    if data.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("secret `{path}` exceeds size limit"),
        ));
    }
    Ok(data)
}

fn extract_supplied_secrets(raw_req: &Value) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Some(obj) = raw_req.get("secrets").and_then(Value::as_object) else {
        return out;
    };
    for (name, val) in obj {
        if let Some(b64) = val.as_str()
            && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
        {
            out.insert(name.clone(), bytes);
        }
    }
    out
}

fn bind_seqpacket_socket(path: &Path) -> io::Result<OwnedFd> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(path);

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let bytes = cpath.as_bytes_with_nul();

    // SAFETY: Creating `AF_UNIX` `SOCK_SEQPACKET` listener socket.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid new socket FD.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: Zero-initialized `sockaddr_un`.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path too long",
        ));
    }
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = b as libc::c_char;
    }
    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;

    // SAFETY: Binding and listening on `owned`.
    if unsafe { libc::bind(owned.as_raw_fd(), (&raw const addr).cast(), addr_len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    // SAFETY: Listening on bound `SOCK_SEQPACKET` socket.
    if unsafe { libc::listen(owned.as_raw_fd(), 64) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(owned)
}

fn create_isolated_empty_netns(id: u64) -> io::Result<()> {
    let ns_path = PathBuf::from(netns(id));
    if let Some(parent) = ns_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if ns_path.exists() {
        return Ok(());
    }
    fs::File::create(&ns_path)?;

    let (r_fd, w_fd) = crate::sys::create_pipe()?;
    // SAFETY: Forking child that calls `unshare(CLONE_NEWNET)` so parent can bind-mount `/proc/pid/ns/net`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(r_fd);
        // SAFETY: Creating empty isolated network namespace.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        let status: u8 = if rc == 0 { 0 } else { 1 };
        // SAFETY: Signaling parent.
        let _ = unsafe { libc::write(w_fd.as_raw_fd(), (&raw const status).cast(), 1) };
        // SAFETY: Sleep briefly until parent finishes bind mount and kills/reaps us.
        unsafe {
            libc::pause();
            libc::_exit(0);
        }
    }

    drop(w_fd);
    let mut status_byte = 1u8;
    // SAFETY: Waiting for child netns creation.
    let _ = unsafe { libc::read(r_fd.as_raw_fd(), (&raw mut status_byte).cast(), 1) };
    let proc_ns = format!("/proc/{pid}/ns/net");
    let mount_res = if status_byte == 0 {
        Command::new("mount")
            .args(["--bind", &proc_ns, &ns_path.to_string_lossy()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        false
    };
    // SAFETY: Terminating and reaping short-lived netns helper child.
    unsafe {
        let _ = libc::kill(pid, libc::SIGKILL);
        let mut st = 0;
        let _ = libc::waitpid(pid, &raw mut st, 0);
    }

    if mount_res {
        Ok(())
    } else {
        let _ = fs::remove_file(&ns_path);
        Err(io::Error::other("failed to bind-mount isolated netns"))
    }
}

fn unmount_and_remove_netns(id: u64) -> io::Result<()> {
    let ns_path = PathBuf::from(netns(id));
    if ns_path.exists() {
        let _ = Command::new("umount")
            .args(["-l", &ns_path.to_string_lossy()])
            .status();
        let _ = fs::remove_file(&ns_path);
    }
    Ok(())
}

fn helper_exists(config: &DaemonConfig, name: &str) -> bool {
    for dir in config.helper_path.split(':') {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn resolve_helper_path(config: &DaemonConfig, name: &str) -> String {
    for dir in config.helper_path.split(':') {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    name.to_string()
}

fn run_helper(
    config: &DaemonConfig,
    call: &HelperCall,
    job: &Value,
    client_fd: Option<i32>,
) -> Result<String, String> {
    run_helper_with_extra_fds(config, call, job, client_fd, &[])
}

fn run_helper_with_extra_fds(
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

fn run_helper_with_stdin_stream(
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

fn audit_and_reply(config: &DaemonConfig, audit: AuditRecord, reply: Value) -> Value {
    if write_audit(&config.audit_socket, &audit).is_err() {
        json!({"version": 1, "result": "unavailable"})
    } else {
        reply
    }
}

fn send_simple_audited(
    config: &DaemonConfig,
    stream: &mut UnixStream,
    verb: &str,
    sandbox: Option<u64>,
    peer: &Peer,
    peer_pid: u32,
    result: WireResult,
) {
    let reply = audit_and_reply(
        config,
        AuditRecord {
            verb: verb.to_string(),
            sandbox,
            peer_uid: peer.uid,
            peer_pid,
            result,
            created: None,
            detail: None,
        },
        json!({"version": 1, "result": result.name()}),
    );
    let _ = write_json_frame(stream, &reply);
}

fn target_sandbox_id(req: &Request) -> Option<u64> {
    match req.kind() {
        RequestKind::Operate(id, _) | RequestKind::Share(id) => Some(id),
        RequestKind::Global | RequestKind::Create => None,
    }
}

fn collect_cache_status(id: u64, caches: &[aos_sandbox_core::spec::Cache]) -> Value {
    let entries: Vec<Value> = caches
        .iter()
        .enumerate()
        .map(|(index, cache)| {
            let data_dir = PathBuf::from(Item::Cache(index).path(id)).join("data");
            let (bytes, files) = measure_tree_usage(&data_dir);
            json!({
                "index": index,
                "path": cache.path,
                "seed": cache.seed,
                "bytes": bytes,
                "files": files,
            })
        })
        .collect();
    Value::Array(entries)
}

fn measure_tree_usage(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (bytes, files)
}

fn cleanup_sandbox_views(id: u64) {
    let views_root = Path::new(RUN_ROOT).join("views");
    let Ok(uid_dirs) = fs::read_dir(&views_root) else {
        return;
    };
    let id_str = id.to_string();
    for uid_entry in uid_dirs.flatten() {
        let sbx_views = uid_entry.path().join(&id_str);
        if !sbx_views.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&sbx_views) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(c_path) = CString::new(p.as_os_str().as_bytes()) {
                    // SAFETY: Lazily detaching any active host export view bind mount.
                    unsafe {
                        let _ = libc::umount2(c_path.as_ptr(), libc::MNT_DETACH);
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&sbx_views);
    }
}

/// Resolved guest execution identity derived from guest `/etc/passwd` and `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedGuestIdentity {
    /// Numeric guest UID.
    pub uid: u32,
    /// Numeric guest primary GID.
    pub gid: u32,
    /// Primary plus supplementary guest GIDs (primary GID first, deduplicated).
    pub groups: Vec<u32>,
    /// Account metadata (`name`, `home`, `shell`).
    pub account: Account,
}

struct PasswdEntry {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

fn parse_guest_passwd(root: &Path) -> Vec<PasswdEntry> {
    let mut entries = Vec::new();
    let Ok(contents) = fs::read_to_string(root.join("etc/passwd")) else {
        return entries;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (parts[2].parse::<u32>(), parts[3].parse::<u32>()) else {
            continue;
        };
        entries.push(PasswdEntry {
            name: parts[0].to_string(),
            uid,
            gid,
            home: if parts[5].is_empty() {
                "/work".to_string()
            } else {
                parts[5].to_string()
            },
            shell: if parts[6].is_empty() {
                "/bin/sh".to_string()
            } else {
                parts[6].to_string()
            },
        });
    }
    entries
}

fn lookup_guest_group_id(root: &Path, group_name: &str) -> Option<u32> {
    let contents = fs::read_to_string(root.join("etc/group")).ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() >= 3 && parts[0] == group_name {
            return parts[2].parse::<u32>().ok();
        }
    }
    None
}

fn lookup_guest_supplementary_groups(root: &Path, username: &str, primary_gid: u32) -> Vec<u32> {
    let mut groups = vec![primary_gid];
    let Ok(contents) = fs::read_to_string(root.join("etc/group")) else {
        return groups;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(gid) = parts[2].parse::<u32>() else {
            continue;
        };
        if parts[3]
            .split(',')
            .any(|member| !member.is_empty() && member.trim() == username)
            && !groups.contains(&gid)
        {
            groups.push(gid);
        }
    }
    groups
}

/// Resolves guest UID, primary GID, supplementary GIDs, and account metadata
/// from a sandbox root's `/etc/passwd` and `/etc/group`.
///
/// When an explicit `--user` (name or UID) is supplied without an explicit
/// `--group`, the user's primary GID from guest `/etc/passwd` is selected
/// instead of inheriting the sandbox default GID.
///
/// # Errors
/// Returns a descriptive error string when a named guest user or group does
/// not exist in the sandbox's `/etc/passwd` or `/etc/group`.
pub fn resolve_guest_identity_from_root(
    root: &Path,
    spec: &Spec,
    command: &aos_sandbox_core::wire::ExecCommand,
    user_name: Option<&str>,
    group_name: Option<&str>,
) -> Result<ResolvedGuestIdentity, String> {
    let passwd = parse_guest_passwd(root);
    let (default_uid, default_gid) = identity(spec, command);

    let (uid, passwd_entry) = if let Some(name) = user_name {
        let entry = passwd
            .into_iter()
            .find(|e| e.name == name)
            .ok_or_else(|| format!("unknown guest user `{name}`"))?;
        (entry.uid, Some(entry))
    } else {
        let entry = passwd.into_iter().find(|e| e.uid == default_uid);
        (default_uid, entry)
    };

    let explicit_user = user_name.is_some() || command.user.is_some();
    let gid = if let Some(gname) = group_name {
        lookup_guest_group_id(root, gname)
            .ok_or_else(|| format!("unknown guest group `{gname}`"))?
    } else if let Some(g) = command.group {
        g
    } else if explicit_user {
        passwd_entry.as_ref().map_or(default_gid, |e| e.gid)
    } else {
        default_gid
    };

    let account = match passwd_entry {
        Some(entry) => Account {
            name: entry.name,
            home: entry.home,
            shell: entry.shell,
        },
        None => default_account(uid),
    };

    let groups = lookup_guest_supplementary_groups(root, &account.name, gid);

    Ok(ResolvedGuestIdentity {
        uid,
        gid,
        groups,
        account,
    })
}

/// Selects the interactive login shell argv for `aos sandbox shell`.
///
/// Uses the guest account's configured login shell with `-l` when it is a
/// usable shell path, falling back to `["/bin/sh", "-i"]` for non-login shells
/// such as `/bin/false` or `/sbin/nologin`.
#[must_use]
pub fn select_login_shell_argv(account_shell: &str) -> Vec<String> {
    let trimmed = account_shell.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "/bin/false"
                | "/usr/bin/false"
                | "/sbin/nologin"
                | "/usr/sbin/nologin"
                | "/bin/nologin"
        )
    {
        return vec!["/bin/sh".to_string(), "-i".to_string()];
    }
    vec![trimmed.to_string(), "-l".to_string()]
}

#[derive(Debug, Clone)]
struct HostSessionMeta {
    host_uid: u32,
    host_user: Option<String>,
    guest_uid: u32,
    guest_user: String,
    tty: bool,
    command: String,
    started_at: u64,
}

struct SessionRegistry {
    next_id: AtomicU64,
    by_sandbox: Mutex<BTreeMap<u64, BTreeMap<u64, HostSessionMeta>>>,
}

impl SessionRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            by_sandbox: Mutex::new(BTreeMap::new()),
        }
    }

    fn record_attached(&self, sandbox_id: u64, meta: HostSessionMeta) -> u64 {
        let session_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.by_sandbox.lock() {
            guard
                .entry(sandbox_id)
                .or_default()
                .insert(session_id, meta);
        }
        session_id
    }

    fn clear_sandbox(&self, sandbox_id: u64) {
        if let Ok(mut guard) = self.by_sandbox.lock() {
            guard.remove(&sandbox_id);
        }
    }

    fn merge_live_sessions(
        &self,
        sandbox_id: u64,
        root_path: &Path,
        live_guest: &[Value],
    ) -> Vec<Value> {
        let live_ids: std::collections::BTreeSet<u64> = live_guest
            .iter()
            .filter_map(|v| v.get("sessionId").and_then(Value::as_u64))
            .filter(|&sid| sid > 0)
            .collect();

        let host_snapshot: BTreeMap<u64, HostSessionMeta> =
            if let Ok(mut guard) = self.by_sandbox.lock() {
                if let Some(map) = guard.get_mut(&sandbox_id) {
                    map.retain(|sid, _| live_ids.contains(sid));
                    map.clone()
                } else {
                    BTreeMap::new()
                }
            } else {
                BTreeMap::new()
            };

        let passwd = parse_guest_passwd(root_path);
        let mut out = Vec::with_capacity(live_guest.len());
        for entry in live_guest {
            let sid = entry.get("sessionId").and_then(Value::as_u64).unwrap_or(0);
            let pid = entry.get("pid").and_then(Value::as_i64).unwrap_or(0);
            if let Some(meta) = host_snapshot.get(&sid) {
                out.push(json!({
                    "sessionId": sid,
                    "pid": pid,
                    "hostUid": meta.host_uid,
                    "hostUser": meta.host_user,
                    "guestUid": meta.guest_uid,
                    "guestUser": meta.guest_user,
                    "tty": meta.tty,
                    "command": meta.command,
                    "startedAt": meta.started_at,
                }));
            } else {
                let guest_uid = entry
                    .get("uid")
                    .and_then(Value::as_u64)
                    .and_then(|u| u32::try_from(u).ok())
                    .unwrap_or(0);
                let guest_user = passwd
                    .iter()
                    .find(|p| p.uid == guest_uid)
                    .map_or_else(|| default_account(guest_uid).name, |p| p.name.clone());
                let tty = entry.get("tty").and_then(Value::as_bool).unwrap_or(false);
                let command = entry
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                out.push(json!({
                    "sessionId": sid,
                    "pid": pid,
                    "hostUid": Value::Null,
                    "hostUser": Value::Null,
                    "guestUid": guest_uid,
                    "guestUser": guest_user,
                    "tty": tty,
                    "command": command,
                    "startedAt": Value::Null,
                }));
            }
        }
        out
    }
}

fn session_registry() -> &'static SessionRegistry {
    static REGISTRY: OnceLock<SessionRegistry> = OnceLock::new();
    REGISTRY.get_or_init(SessionRegistry::new)
}

fn default_account(uid: u32) -> Account {
    if uid == 0 {
        Account {
            name: "root".to_string(),
            home: "/root".to_string(),
            shell: "/bin/sh".to_string(),
        }
    } else {
        Account {
            name: format!("u{uid}"),
            home: "/work".to_string(),
            shell: "/bin/sh".to_string(),
        }
    }
}

const MAX_CONFIG_MODULES: usize = 32;
const MAX_CONFIG_MODULE_BYTES: usize = 1_048_576;

/// Parses and validates an optional `config_modules` array from a `create` or
/// `configure` request.
fn parse_config_modules(raw: Option<&Value>) -> Result<Option<Vec<(String, String)>>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let arr = val
        .as_array()
        .ok_or_else(|| "config_modules must be an array".to_string())?;
    if arr.len() > MAX_CONFIG_MODULES {
        return Err(format!("too many config_modules (max {MAX_CONFIG_MODULES})"));
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "config module missing name".to_string())?;
        let content = entry
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| "config module missing content".to_string())?;
        if !valid_config_module_name(name) {
            return Err(format!("invalid config module name `{name}`"));
        }
        if content.len() > MAX_CONFIG_MODULE_BYTES || content.contains('\0') {
            return Err(format!("invalid config module content for `{name}`"));
        }
        if !seen.insert(name.to_string()) {
            return Err(format!("duplicate config module `{name}`"));
        }
        out.push((name.to_string(), content.to_string()));
    }

    Ok(Some(out))
}

fn valid_config_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name.starts_with("00-host-")
        && name.ends_with(".nix")
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Atomically writes host-layered Nix configuration modules under
/// `/var/lib/aos-sandbox/sandboxes/<id>/config/` (`0755`, files `0644`).
fn write_config_modules(id: u64, modules: &[(String, String)]) -> io::Result<()> {
    let target = PathBuf::from(Item::Config.path(id));
    if modules.is_empty() {
        if target.exists() {
            fs::remove_dir_all(&target)?;
        }
        return Ok(());
    }

    let staging = PathBuf::from(sandbox_dir(id)).join(".config.staging");
    let backup = PathBuf::from(sandbox_dir(id)).join(".config.old");
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    if backup.exists() {
        fs::remove_dir_all(&backup)?;
    }
    fs::create_dir_all(&staging)?;
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;

    for (name, content) in modules {
        let dest = staging.join(name);
        fs::write(&dest, content.as_bytes())?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))?;
    }

    let had_target = target.exists();
    if had_target {
        fs::rename(&target, &backup)?;
    }
    if let Err(err) = fs::rename(&staging, &target) {
        if had_target {
            let _ = fs::rename(&backup, &target);
        }
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }
    if had_target {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

/// Lists sorted host-layered `.nix` module filenames staged for sandbox `id`.
fn list_config_modules(id: u64) -> Vec<String> {
    let dir = PathBuf::from(Item::Config.path(id));
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let ft = e.file_type().ok()?;
            if !ft.is_file() {
                return None;
            }
            let name = e.file_name().into_string().ok()?;
            if name.ends_with(".nix") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

/// Copies host-layered Nix config modules from `parent_id` to `child_id` on
/// same-owner fork.
fn copy_config_modules(parent_id: u64, child_id: u64) -> io::Result<()> {
    let names = list_config_modules(parent_id);
    if names.is_empty() {
        return Ok(());
    }
    let src_dir = PathBuf::from(Item::Config.path(parent_id));
    let mut modules = Vec::with_capacity(names.len());
    for name in names {
        let content = fs::read_to_string(src_dir.join(&name))?;
        modules.push((name, content));
    }
    write_config_modules(child_id, &modules)
}
