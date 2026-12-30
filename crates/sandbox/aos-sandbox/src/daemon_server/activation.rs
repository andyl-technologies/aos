//! Sandbox runtime activation, teardown, secret staging, and crash recovery.
//!
//! Executes the strict `Activation.startSteps` sequence
//! (`rootfs -> net -> store -> binds -> publish -> unit`), tears resources down
//! in exact reverse order, stages/unstages credentials around transient unit
//! startup, and reconciles orphaned resources on daemon startup.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::Command;

use aos_sandbox_core::addr::format_dotted;
use aos_sandbox_core::alloc::host_uid;
use aos_sandbox_core::firewall::remove_with_proxy as fw_remove_with_proxy;
use aos_sandbox_core::helpers::HelperCall;
use aos_sandbox_core::host_policy::{HostPolicy, Root};
use aos_sandbox_core::layout::{
    Item, RUN_ROOT, Runtime, SLICE, netns, publish_unit, run_dir, sandbox_dir,
    sandbox_slice_for_chain, socket_unit, unit,
};
use aos_sandbox_core::report::UnitState;
use aos_sandbox_core::spec::{InitMode, MAX_SECRET_BYTES, SecretSource, valid_store_path};
use aos_sandbox_core::unit::UnitHost;
use base64::Engine;
use serde_json::{Map, Value, json};

use crate::state::{
    LoadedSandbox, list_sandbox_dir_ids, list_sandboxes, load_host_policy, load_sandbox,
};
use crate::sys::{
    FileLock, atomic_write_file, create_pipe, open_under_allowed_roots_as_user,
    verify_socket_under_allowed_roots_as_user,
};
use crate::systemd::{EphemeralOutputBind, SystemdClient};

use super::DaemonConfig;
use super::config_modules::list_config_modules;
use super::configure_net::{run_net_rules_helper, run_net_up_helper};
use super::helpers::{
    helper_exists, run_bind_sync_helper, run_helper, run_helper_with_extra_fds,
    run_store_sync_helper,
};
use super::nesting::{ancestor_chain_for, ensure_private_run_dir};

/// Reconciles live units, runtime mounts, and network namespaces on daemon startup.
pub(crate) async fn recover_on_startup(config: &DaemonConfig, systemd: &SystemdClient) {
    super::build_brokers::prune_nar_hash_cache_on_startup();
    let policy = load_host_policy(Some(&config.policy_path)).ok();
    let dir_ids = list_sandbox_dir_ids();

    for id in &dir_ids {
        let _lock = FileLock::lock_exclusive(Path::new(&Item::Lock.path(*id))).ok();
        let obs = systemd.observe_unit(&unit(*id)).await;
        if obs.unit_state() != UnitState::Absent {
            // Scrub any staged credential files left behind by a mid-start daemon crash.
            unstage_secrets(*id);
            if let (Some(pol), Ok(Some(sbx))) = (&policy, load_sandbox(*id)) {
                let all = list_sandboxes().unwrap_or_default();
                let _ = run_net_rules_helper(config, pol, &sbx, &all);
                let _ = super::net_proxy_sync::sync_sandbox_policy(config, &sbx, false);
                let _ = run_store_sync_helper(config, pol, &sbx);
                let _ = run_bind_sync_helper(config, pol, &sbx);
                if sbx.spec.nesting.max_depth > 0 {
                    let _ = super::child_listeners::start_child_listener(config, systemd, *id);
                }
                if sbx.spec.nesting.build_broker {
                    let _ = super::build_brokers::start_build_broker(config, pol, &sbx);
                }
            }
        } else {
            let _ = stop_sandbox_locked(config, systemd, policy.as_ref(), *id).await;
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
                    Some(pol) => json!({
                        "script": fw_remove_with_proxy(
                            pol.subnet,
                            id,
                            pol.gateway(),
                            config.net_proxy_port,
                        )
                    }),
                    None => json!({}),
                };
                let _ = run_helper(config, &HelperCall::NetDown(id), &job, None);
                let _ = unmount_and_remove_netns(id);
            }
        }
    }
}

/// Extracts the leading numeric sandbox ID from an `aos-sandbox-<id>*` unit name.
pub(crate) fn parse_unit_sandbox_id(unit_name: &str) -> Option<u64> {
    let rest = unit_name.strip_prefix("aos-sandbox-")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok()
}

/// Activates all runtime resources for a locked sandbox in strict
/// `rootfs -> net -> store -> binds -> publish -> unit` order.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_sandbox_locked(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    all: &BTreeMap<u64, LoadedSandbox>,
    owner_home: &str,
    owner_gid: u32,
    owner_groups: &[u32],
    supplied_secrets: &BTreeMap<String, Vec<u8>>,
    output_binds: &[EphemeralOutputBind],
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
    let mut rootfs_job_map = Map::new();
    rootfs_job_map.insert("slot".to_string(), json!(sbx.meta.slot));
    rootfs_job_map.insert("uidBase".to_string(), json!(policy.uid_base));
    rootfs_job_map.insert("base".to_string(), json!(sbx.spec.base));
    rootfs_job_map.insert("init".to_string(), json!(policy.init));
    rootfs_job_map.insert("user".to_string(), json!(sbx.spec.user));
    rootfs_job_map.insert("group".to_string(), json!(sbx.spec.group));
    rootfs_job_map.insert("caches".to_string(), json!(caches_json));
    if sbx.spec.base.starts_with("terrane:") {
        rootfs_job_map.insert(
            "terrane".to_string(),
            json!({
                "store": policy.terrane.store,
                "ipcDir": policy.terrane.ipc_dir,
                "domains": policy.terrane.domains,
                "issuers": policy.terrane.issuers,
            }),
        );
    }
    let rootfs_job = Value::Object(rootfs_job_map);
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

    // Register the sandbox's immutable ID, disclosure domain, and network policy
    // with `aos-net-proxy` BEFORE starting the container unit or build broker.
    super::net_proxy_sync::sync_sandbox_policy(config, sbx, false).map_err(|e| ("net-proxy", e))?;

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

    // Bind per-sandbox attenuated child daemon socket BEFORE starting the
    // container unit so `--bind=<child.sock>:/run/host/sandbox.sock` succeeds.
    if sbx.spec.nesting.max_depth > 0 {
        super::child_listeners::start_child_listener(config, systemd, id)
            .map_err(|e| ("child-socket", e))?;
    }

    // Bind per-sandbox `aos-build-broker` socket BEFORE starting the container
    // unit so `--bind=<build.sock>:/run/host/build.sock` succeeds.
    if sbx.spec.nesting.build_broker {
        super::build_brokers::start_build_broker(config, policy, sbx)
            .map_err(|e| ("build-broker", e))?;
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
        ensure_private_run_dir(id).map_err(|e| ("sockets", e))?;
        let sockets_dir = Runtime::Sockets.path(id);
        fs::create_dir_all(&sockets_dir)
            .map_err(|e| ("sockets", format!("mkdir sockets dir: {e}")))?;
        // `/run/aos-sandbox/<id>` is strictly `0o700` (`root:root`), blocking all
        // non-root host traversal into `sockets/`. `sockets/` itself stays `0o755`
        // because `systemd-nspawn` bind-mounts it un-idmapped onto `/run/host/sockets`,
        // where shifted guest UIDs (`uid_first..+65536`) need `o+rx` to connect.
        let _ = fs::set_permissions(&sockets_dir, fs::Permissions::from_mode(0o755));
        for sock in &sbx.spec.sockets {
            // Verify the full socket leaf path beneath `socketRoots` as the sandbox owner
            // using `openat2(O_PATH | O_NOFOLLOW | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
            // RESOLVE_NO_MAGICLINKS)` + `fstat(S_IFSOCK)` before spawning `systemd-socket-proxyd`.
            let _sock_fd = verify_socket_under_allowed_roots_as_user(
                &policy.socket_roots,
                owner_home,
                &sock.path,
                sbx.meta.owner,
                owner_gid,
                owner_groups,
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
    let ancestors = ancestor_chain_for(all, sbx);
    let needs_parent_slice = sbx.spec.nesting.max_depth > 0 || sbx.spec.nesting.build_broker;
    let self_slice_id = needs_parent_slice.then_some(id);
    let slice_name = sandbox_slice_for_chain(&ancestors, self_slice_id);

    // Hard-cap the parent slice (`aos-sandbox-p<...>-p<id>.slice`) with this
    // sandbox's MemoryMax, MemorySwapMax=0, CPUQuotaPerSecUSec, and TasksMax
    // before starting the unit so the parent + all descendants (including
    // ephemeral build workers spawned under `build_broker = true`) share one ceiling.
    if needs_parent_slice
        && let Err(err) = systemd
            .set_slice_limits(&slice_name, &sbx.spec.limits)
            .await
    {
        unstage_secrets(id);
        return Err(("unit", err));
    }

    if !output_binds.is_empty()
        && let Err(err) = prepare_ephemeral_output_binds(id, policy, sbx, output_binds)
    {
        unstage_secrets(id);
        return Err(("unit", err));
    }

    let has_host_config = !list_config_modules(id).is_empty();
    let start_unit_res = systemd
        .start_sandbox_unit(
            &host,
            &sbx.spec,
            &config.nspawn_bin,
            exec_sock_fd,
            has_host_config,
            policy.host_registry.as_deref(),
            Some(&slice_name),
            output_binds,
            policy.allow_kvm,
        )
        .await;
    // Always unstage secrets immediately once the unit starts or fails.
    unstage_secrets(id);
    start_unit_res.map_err(|e| ("unit", e))?;

    Ok(())
}

/// Tears down all runtime resources for a locked sandbox in reverse activation order.
pub(crate) async fn stop_sandbox_locked(
    config: &DaemonConfig,
    systemd: &SystemdClient,
    policy: Option<&HostPolicy>,
    id: u64,
) -> Result<(), (&'static str, String)> {
    // 1. unit: thaw -> stop sandbox -> stop sockets -> unstage secrets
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

    // Stop any per-sandbox build broker, revoke proxy policy (kills live CONNECT
    // tunnels immediately), and stop attenuated child daemon socket before tearing down runtime dirs.
    super::build_brokers::stop_build_broker(id);
    super::net_proxy_sync::remove_sandbox_policy(config, id);
    super::child_listeners::stop_child_listener(id);

    // 5. net
    if helper_exists(config, "aos-sbx-net")
        && let Some(pol) = policy
    {
        let slot = load_sandbox(id).ok().flatten().map_or(0, |s| s.meta.slot);
        let script = fw_remove_with_proxy(pol.subnet, id, pol.gateway(), config.net_proxy_port);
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
        if bytes.len() > MAX_SECRET_BYTES {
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
    secret_roots: &[Root],
    owner_home: &str,
    path: &str,
    uid: u32,
    gid: u32,
    groups: &[u32],
) -> io::Result<Vec<u8>> {
    let fd =
        open_under_allowed_roots_as_user(secret_roots, owner_home, path, uid, gid, groups, false)?;
    let file = fs::File::from(fd);
    let mut data = Vec::new();
    io::Read::read_to_end(
        &mut io::Read::take(file, (MAX_SECRET_BYTES + 1) as u64),
        &mut data,
    )?;
    if data.len() > MAX_SECRET_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("secret `{path}` exceeds size limit"),
        ));
    }
    Ok(data)
}

/// Decodes base64-encoded start-supplied secret payloads from a `start` request.
pub(crate) fn extract_supplied_secrets(raw_req: &Value) -> BTreeMap<String, Vec<u8>> {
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

    let (r_fd, w_fd) = create_pipe()?;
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

/// Lazily unmounts and removes any host export view bind mounts for sandbox `id`.
pub(crate) fn cleanup_sandbox_views(id: u64) {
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

/// Extracts optional ephemeral derivation output bind mounts from a `start`
/// request (`"output_binds": [{"name": "out", "store_path": "/nix/store/..."}]`).
pub(crate) fn extract_output_binds(raw_req: &Value) -> Result<Vec<EphemeralOutputBind>, String> {
    let Some(val) = raw_req.get("output_binds") else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| "output_binds must be a JSON array".to_string())?;
    let mut binds = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item
            .as_object()
            .ok_or_else(|| "each output_binds entry must be an object".to_string())?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "output_binds entry missing string `name`".to_string())?
            .to_string();
        let store_path = obj
            .get("store_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "output_binds entry missing string `store_path`".to_string())?
            .to_string();
        binds.push(EphemeralOutputBind { name, store_path });
    }
    Ok(binds)
}

fn valid_ephemeral_output_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
}

fn prepare_ephemeral_output_binds(
    id: u64,
    policy: &HostPolicy,
    sbx: &LoadedSandbox,
    binds: &[EphemeralOutputBind],
) -> Result<(), String> {
    if sbx.spec.init_mode != InitMode::Ephemeral {
        return Err("output_binds are only permitted for ephemeral build workers".to_string());
    }
    let mut seen_names = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let protected: BTreeSet<&str> = sbx
        .spec
        .roots
        .iter()
        .map(String::as_str)
        .chain([sbx.spec.base.as_str(), policy.init.as_str()])
        .collect();

    for bind in binds {
        if !valid_ephemeral_output_name(&bind.name) {
            return Err(format!("invalid output_binds name `{}`", bind.name));
        }
        if !valid_store_path(&bind.store_path) {
            return Err(format!(
                "invalid output_binds store_path `{}`",
                bind.store_path
            ));
        }
        if !seen_names.insert(bind.name.as_str()) {
            return Err(format!("duplicate output_binds name `{}`", bind.name));
        }
        if !seen_paths.insert(bind.store_path.as_str()) {
            return Err(format!(
                "duplicate output_binds store_path `{}`",
                bind.store_path
            ));
        }
        if protected.contains(bind.store_path.as_str()) {
            return Err(format!(
                "output_binds store_path `{}` collides with read-only sandbox input",
                bind.store_path
            ));
        }
    }

    let guest_root_uid = u32::try_from(host_uid(policy.uid_base, sbx.meta.slot, 0))
        .map_err(|_| "slot host UID overflow".to_string())?;
    let work_dir = PathBuf::from(sandbox_dir(id)).join("work");
    let build_dir = work_dir.join(".aos-build");
    let store_work_dir = work_dir.join(".aos-store");

    for dir in [&build_dir, &store_work_dir] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let _ = chown(dir, Some(guest_root_uid), Some(guest_root_uid));
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }

    let root_build = PathBuf::from(run_dir(id)).join("root/build");
    if PathBuf::from(run_dir(id)).join("root").is_dir() {
        let _ = fs::create_dir_all(&root_build);
        let _ = chown(&root_build, Some(guest_root_uid), Some(guest_root_uid));
        let _ = fs::set_permissions(&root_build, fs::Permissions::from_mode(0o755));
    }

    // Declared `$out` paths MUST NOT pre-exist inside `<work>/.aos-store` so
    // builders can freely create them as regular files, symlinks, or
    // directories (and `rm -rf $out` / `is_raw_unpack` never hits `EISDIR` or
    // `EBUSY`). Clean any stale leftovers from a prior aborted run.
    let output_bases: BTreeSet<&str> = binds
        .iter()
        .filter_map(|b| b.store_path.strip_prefix("/nix/store/"))
        .collect();
    for base_name in &output_bases {
        let stale = store_work_dir.join(base_name);
        if let Ok(meta) = fs::symlink_metadata(&stale) {
            if meta.is_dir() {
                let _ = fs::remove_dir_all(&stale);
            } else {
                let _ = fs::remove_file(&stale);
            }
        }
    }

    // Linux `mount --bind` cannot bind-mount a symlink onto a path; mirror any
    // symlink input entries from the mounted store stage directly into
    // `<work>/.aos-store` (regular files and directories are bind-mounted
    // read-only on top by `systemd-nspawn`).
    let store_stage = PathBuf::from(Runtime::Store.path(id));
    if let Ok(entries) = fs::read_dir(&store_stage) {
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let Some(name_str) = name_os.to_str() else {
                continue;
            };
            if name_str.starts_with('.') || output_bases.contains(name_str) {
                continue;
            }
            let src_path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&src_path)
                && meta.file_type().is_symlink()
                && let Ok(target) = fs::read_link(&src_path)
            {
                let dst_link = store_work_dir.join(name_str);
                let _ = fs::remove_file(&dst_link);
                let _ = std::os::unix::fs::symlink(&target, &dst_link);
            }
        }
    }

    Ok(())
}
