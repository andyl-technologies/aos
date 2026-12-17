//! Systemd D-Bus client for sandbox transient units, freezing, and cgroup metrics.
//!
//! Talks directly to `org.freedesktop.systemd1` over the system bus via `zbus`,
//! passing `ExtraFileDescriptors` (`a(hs)`) for `exec.sock` and enforcing an
//! empty environment on every `systemd-nspawn` transient unit.

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use aos_sandbox_core::layout::{run_dir, sandbox_dir, unit};
use aos_sandbox_core::report::UnitState;
use aos_sandbox_core::spec::{InitMode, Limits, Spec};
use aos_sandbox_core::unit::{
    UnitHost, argv as unit_argv, properties_with_slice as unit_properties_with_slice,
};
use zbus::Connection;
use zbus::zvariant::{Fd as ZFd, OwnedObjectPath, Value};

/// Live cgroup and unit metadata observed for one sandbox unit.
#[derive(Debug, Clone, Default)]
pub struct ObservedUnit {
    /// Running, frozen, or absent.
    pub state: Option<UnitState>,
    /// Cgroup v2 path relative to `/sys/fs/cgroup`.
    pub cgroup: String,
    /// Current memory usage in bytes.
    pub memory_current: u64,
    /// Peak memory usage in bytes.
    pub memory_peak: u64,
    /// Cumulative CPU usage in microseconds.
    pub cpu_usage: u64,
    /// Cumulative CPU throttled time in microseconds.
    pub cpu_throttled: u64,
    /// Current cgroup task count.
    pub tasks_current: u64,
    /// OOM kills recorded since the unit started.
    pub oom_kills: u64,
}

impl ObservedUnit {
    /// Returns the observed [`UnitState`], defaulting to [`UnitState::Absent`].
    #[must_use]
    pub fn unit_state(&self) -> UnitState {
        self.state.unwrap_or(UnitState::Absent)
    }
}

/// Thin async wrapper around the system D-Bus connection to `systemd`.
#[derive(Clone)]
pub struct SystemdClient {
    conn: Connection,
}

impl SystemdClient {
    /// Connects to the host system D-Bus.
    ///
    /// # Errors
    /// Returns an error if connecting to the system bus fails.
    pub async fn connect() -> Result<Self, String> {
        let conn = Connection::system()
            .await
            .map_err(|e| format!("connect system D-Bus: {e}"))?;
        Ok(Self { conn })
    }

    /// Configures runtime cgroupv2 resource ceilings (`MemoryMax`,
    /// `MemorySwapMax=0`, `CPUQuotaPerSecUSec`, `TasksMax`) on nested systemd
    /// slice `slice_name` via `SetUnitProperties`, ensuring the parent sandbox
    /// and all of its nested descendants share a single hard-capped cgroup
    /// subtree.
    ///
    /// # Errors
    /// Returns an error if the systemd D-Bus `SetUnitProperties` call fails.
    pub async fn set_slice_limits(&self, slice_name: &str, limits: &Limits) -> Result<(), String> {
        let props: Vec<(String, Value<'_>)> = vec![
            ("MemoryAccounting".to_string(), Value::Bool(true)),
            ("CPUAccounting".to_string(), Value::Bool(true)),
            ("TasksAccounting".to_string(), Value::Bool(true)),
            ("MemoryMax".to_string(), Value::U64(limits.memory)),
            ("MemorySwapMax".to_string(), Value::U64(0)),
            (
                "CPUQuotaPerSecUSec".to_string(),
                Value::U64(limits.cpu.saturating_mul(10_000)),
            ),
            ("TasksMax".to_string(), Value::U64(limits.tasks)),
        ];
        self.conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "SetUnitProperties",
                &(slice_name, true, props),
            )
            .await
            .map_err(|e| format!("SetUnitProperties({slice_name}): {e}"))?;
        Ok(())
    }

    /// Starts the transient `systemd-nspawn` service for a sandbox, passing
    /// `exec_sock` via `ExtraFileDescriptors` so PID 1 inherits it as FD 3.
    /// When `has_host_config` is `true`, uses the extended 300-second startup
    /// timeout for first-boot `/run/host/config/modules` convergence.
    /// When `host_registry` points to an existing directory on the host,
    /// bind-mounts it read-only at `/run/host/registry` for offline `apm install`.
    /// When `slice_override` is `Some`, assigns the unit to that explicit
    /// ancestor-chain slice (`aos-sandbox-p<...>.slice`).
    /// When `ephemeral_output_binds` is non-empty for an [`InitMode::Ephemeral`]
    /// worker, bind-mounts `/build` and each declared `/nix/store/<output>` path
    /// writable over the read-only `/nix/store` from `<worker>/work/.aos-out/`.
    ///
    /// # Errors
    /// Returns an error if `StartTransientUnit` or waiting for the start job fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_sandbox_unit(
        &self,
        host: &UnitHost,
        spec: &Spec,
        nspawn_bin: &str,
        exec_sock: OwnedFd,
        has_host_config: bool,
        host_registry: Option<&str>,
        slice_override: Option<&str>,
        ephemeral_output_binds: &[EphemeralOutputBind],
        allow_kvm: bool,
    ) -> Result<(), String> {
        let unit_name = unit(host.id);
        let _ = self.reset_failed_unit(&unit_name).await;

        let scoped_nix = crate::scoped_store::scoped_store_state_path(host.id)
            .is_file()
            .then(|| crate::scoped_store::scoped_nix_parent_dir(host.id));
        let full_argv = build_nspawn_argv_with_options(
            nspawn_bin,
            host,
            spec,
            host_registry,
            scoped_nix.as_deref(),
            ephemeral_output_binds,
            allow_kvm,
        );

        let mut props: Vec<(String, Value<'_>)> = Vec::new();
        let mut device_allow: Vec<(String, String)> = Vec::new();
        let mut log_extra_fields: Vec<Vec<u8>> = Vec::new();

        for (key, val) in unit_properties_with_slice(host, spec, slice_override) {
            match key.as_str() {
                "MemoryMax" | "MemorySwapMax" | "TasksMax" | "LimitCORE" => {
                    let num = val
                        .parse::<u64>()
                        .map_err(|e| format!("invalid {key}={val}: {e}"))?;
                    props.push((key, Value::U64(num)));
                }
                "CPUQuota" => {
                    let pct = val
                        .trim_end_matches('%')
                        .parse::<u64>()
                        .map_err(|e| format!("invalid CPUQuota={val}: {e}"))?;
                    // systemd encodes CPUQuota=N% as CPUQuotaPerSecUSec = N * 10_000 usec.
                    props.push((
                        "CPUQuotaPerSecUSec".to_string(),
                        Value::U64(pct.saturating_mul(10_000)),
                    ));
                }
                "Delegate" => {
                    props.push((key, Value::Bool(val == "yes")));
                }
                "DeviceAllow" => {
                    if let Some((dev, perms)) = val.split_once(' ') {
                        // Defense-in-depth: never expose `/dev/kvm` unless BOTH
                        // `host_policy.allow_kvm` and `spec.kvm` are true.
                        if dev == "/dev/kvm" && !(allow_kvm && spec.kvm) {
                            continue;
                        }
                        device_allow.push((dev.to_string(), perms.to_string()));
                    }
                }
                "LogExtraFields" => {
                    log_extra_fields.push(val.into_bytes());
                }
                _ => {
                    props.push((key, Value::from(val)));
                }
            }
        }

        if !device_allow.is_empty() {
            props.push(("DeviceAllow".to_string(), Value::from(device_allow)));
        }
        if !log_extra_fields.is_empty() {
            props.push(("LogExtraFields".to_string(), Value::from(log_extra_fields)));
        }

        // Empty environment so no SYSTEMD_NSPAWN_* switch reaches nspawn.
        let empty_env: Vec<String> = Vec::new();
        props.push(("Environment".to_string(), Value::from(empty_env)));

        let exec_start: Vec<(String, Vec<String>, bool)> =
            vec![(nspawn_bin.to_string(), full_argv, false)];
        props.push(("ExecStart".to_string(), Value::from(exec_start)));

        let extra_fds: Vec<(ZFd<'_>, String)> = vec![(ZFd::from(&exec_sock), "exec".to_string())];
        props.push(("ExtraFileDescriptors".to_string(), Value::from(extra_fds)));

        // Allow sufficient startup time for Phase-1/Phase-2 native abilities
        // activation and optional first-boot `/run/host/config/modules` convergence.
        let timeout_usec: u64 = if has_host_config {
            300_000_000
        } else {
            180_000_000
        };
        props.push(("TimeoutStartUSec".to_string(), Value::U64(timeout_usec)));

        self.start_transient_and_wait(&unit_name, props).await
    }

    /// Starts a generic transient service unit and waits for activation.
    ///
    /// # Errors
    /// Returns an error if `StartTransientUnit` or waiting for completion fails.
    pub async fn start_transient_service(
        &self,
        unit_name: &str,
        description: &str,
        slice: &str,
        exec_path: &str,
        argv: Vec<String>,
        extra_props: Vec<(String, Value<'_>)>,
    ) -> Result<(), String> {
        let _ = self.reset_failed_unit(unit_name).await;

        let mut props: Vec<(String, Value<'_>)> = vec![
            (
                "Description".to_string(),
                Value::from(description.to_string()),
            ),
            ("Slice".to_string(), Value::from(slice.to_string())),
            ("Type".to_string(), Value::from("simple".to_string())),
            (
                "ExecStart".to_string(),
                Value::from(vec![(exec_path.to_string(), argv, false)]),
            ),
        ];
        props.extend(extra_props);
        self.start_transient_and_wait(unit_name, props).await
    }

    /// Starts a transient service unit with inherited `ExtraFileDescriptors` (`FD 3+`).
    ///
    /// # Errors
    /// Returns an error if `StartTransientUnit` or waiting for activation fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_transient_service_with_fds(
        &self,
        unit_name: &str,
        description: &str,
        slice: &str,
        exec_path: &str,
        argv: Vec<String>,
        extra_props: Vec<(String, Value<'_>)>,
        fds: Vec<(OwnedFd, String)>,
    ) -> Result<(), String> {
        let _ = self.reset_failed_unit(unit_name).await;

        let mut props: Vec<(String, Value<'_>)> = vec![
            (
                "Description".to_string(),
                Value::from(description.to_string()),
            ),
            ("Slice".to_string(), Value::from(slice.to_string())),
            ("Type".to_string(), Value::from("simple".to_string())),
            (
                "CollectMode".to_string(),
                Value::from("inactive-or-failed".to_string()),
            ),
            (
                "ExecStart".to_string(),
                Value::from(vec![(exec_path.to_string(), argv, false)]),
            ),
        ];
        props.extend(extra_props);

        if !fds.is_empty() {
            let extra_fds: Vec<(ZFd<'_>, String)> = fds
                .iter()
                .map(|(fd, name)| (ZFd::from(fd), name.clone()))
                .collect();
            props.push(("ExtraFileDescriptors".to_string(), Value::from(extra_fds)));
        }

        self.start_transient_and_wait(unit_name, props).await
    }

    /// Starts a transient `.socket` unit paired with an auxiliary socket-activated
    /// `.service` unit (e.g. `systemd-socket-proxyd`).
    ///
    /// Both units must share the same unit prefix (`<base>.socket` and
    /// `<base>.service`) so systemd routes incoming connections on the socket
    /// directly to FD 3 (`SD_LISTEN_FDS_START`) of the auxiliary service on demand.
    ///
    /// # Errors
    /// Returns an error if `StartTransientUnit` fails or the socket fails to bind
    /// (for example on TCP port conflict).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_transient_socket_proxy(
        &self,
        socket_unit_name: &str,
        service_unit_name: &str,
        socket_description: &str,
        listen_stream: &str,
        socket_mode: Option<u32>,
        service_description: &str,
        slice: &str,
        exec_path: &str,
        argv: Vec<String>,
        service_extra_props: Vec<(String, Value<'_>)>,
    ) -> Result<(), String> {
        let _ = self.reset_failed_unit(socket_unit_name).await;
        let _ = self.reset_failed_unit(service_unit_name).await;

        let listen: Vec<(String, String)> = vec![("Stream".to_string(), listen_stream.to_string())];
        let mut sock_props: Vec<(String, Value<'_>)> = vec![
            (
                "Description".to_string(),
                Value::from(socket_description.to_string()),
            ),
            ("Listen".to_string(), Value::from(listen)),
            (
                "CollectMode".to_string(),
                Value::from("inactive-or-failed".to_string()),
            ),
        ];
        if let Some(mode) = socket_mode {
            sock_props.push(("SocketMode".to_string(), Value::U32(mode)));
        }

        let mut svc_props: Vec<(String, Value<'_>)> = vec![
            (
                "Description".to_string(),
                Value::from(service_description.to_string()),
            ),
            ("Slice".to_string(), Value::from(slice.to_string())),
            ("Type".to_string(), Value::from("simple".to_string())),
            (
                "CollectMode".to_string(),
                Value::from("inactive-or-failed".to_string()),
            ),
            (
                "BindsTo".to_string(),
                Value::from(vec![socket_unit_name.to_string()]),
            ),
            (
                "After".to_string(),
                Value::from(vec![socket_unit_name.to_string()]),
            ),
            (
                "ExecStart".to_string(),
                Value::from(vec![(exec_path.to_string(), argv, false)]),
            ),
        ];
        svc_props.extend(service_extra_props);

        let aux: Vec<(String, Vec<(String, Value<'_>)>)> =
            vec![(service_unit_name.to_string(), svc_props)];
        self.start_transient_with_aux(socket_unit_name, sock_props, aux)
            .await
    }

    async fn start_transient_and_wait(
        &self,
        unit_name: &str,
        props: Vec<(String, Value<'_>)>,
    ) -> Result<(), String> {
        self.start_transient_with_aux(unit_name, props, Vec::new())
            .await
    }

    async fn start_transient_with_aux(
        &self,
        unit_name: &str,
        props: Vec<(String, Value<'_>)>,
        aux: Vec<(String, Vec<(String, Value<'_>)>)>,
    ) -> Result<(), String> {
        let reply = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "StartTransientUnit",
                &(unit_name, "replace", props, aux),
            )
            .await
            .map_err(|e| format!("StartTransientUnit({unit_name}): {e}"))?;

        let job_path: OwnedObjectPath = reply
            .body()
            .deserialize()
            .map_err(|e| format!("deserialize job path: {e}"))?;
        self.wait_for_job(&job_path, unit_name).await?;
        if unit_name.ends_with(".service") || unit_name.ends_with(".socket") {
            let obs = self.observe_unit(unit_name).await;
            if obs.unit_state() == UnitState::Absent {
                return Err(format!("unit {unit_name} failed to reach active state"));
            }
        }
        Ok(())
    }

    /// Stops `unit_name` idempotently (succeeds if the unit does not exist).
    ///
    /// # Errors
    /// Returns an error if systemd refuses to stop an existing unit.
    pub async fn stop_unit(&self, unit_name: &str) -> Result<(), String> {
        let res = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "StopUnit",
                &(unit_name, "replace"),
            )
            .await;

        match res {
            Ok(reply) => {
                let job_path: OwnedObjectPath = reply
                    .body()
                    .deserialize()
                    .map_err(|e| format!("deserialize stop job: {e}"))?;
                self.wait_for_job(&job_path, unit_name).await?;
                let _ = self.reset_failed_unit(unit_name).await;
                Ok(())
            }
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("NoSuchUnit") || msg.contains("not loaded") {
                    Ok(())
                } else {
                    Err(format!("StopUnit({unit_name}): {msg}"))
                }
            }
        }
    }

    /// Freezes the cgroup of `unit_name`.
    ///
    /// # Errors
    /// Returns an error if systemd fails to freeze the unit.
    pub async fn freeze_unit(&self, unit_name: &str) -> Result<(), String> {
        self.conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "FreezeUnit",
                &(unit_name,),
            )
            .await
            .map_err(|e| format!("FreezeUnit({unit_name}): {e}"))?;
        Ok(())
    }

    /// Thaws the cgroup of `unit_name` idempotently.
    ///
    /// # Errors
    /// Returns an error if thawing an active frozen unit fails.
    pub async fn thaw_unit(&self, unit_name: &str) -> Result<(), String> {
        let res = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "ThawUnit",
                &(unit_name,),
            )
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("NoSuchUnit") || msg.contains("not loaded") {
                    Ok(())
                } else {
                    Err(format!("ThawUnit({unit_name}): {msg}"))
                }
            }
        }
    }

    /// Clears a unit's failed state if present.
    pub async fn reset_failed_unit(&self, unit_name: &str) -> Result<(), String> {
        let _ = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "ResetFailedUnit",
                &(unit_name,),
            )
            .await;
        Ok(())
    }

    /// Lists all loaded systemd units matching `pattern` (e.g. `"aos-sandbox-*"`).
    ///
    /// # Errors
    /// Returns an error if the D-Bus query fails.
    pub async fn list_units_matching(&self, pattern: &str) -> Result<Vec<String>, String> {
        let states: Vec<&str> = Vec::new();
        let patterns = vec![pattern];
        let reply = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "ListUnitsByPatterns",
                &(states, patterns),
            )
            .await
            .map_err(|e| format!("ListUnitsByPatterns({pattern}): {e}"))?;

        type Entry = (
            String,
            String,
            String,
            String,
            String,
            String,
            OwnedObjectPath,
            u32,
            String,
            OwnedObjectPath,
        );
        let entries: Vec<Entry> = reply
            .body()
            .deserialize()
            .map_err(|e| format!("deserialize unit list: {e}"))?;
        Ok(entries.into_iter().map(|e| e.0).collect())
    }

    /// Observes live unit state and cgroup v2 resource metrics for `unit_name`.
    pub async fn observe_unit(&self, unit_name: &str) -> ObservedUnit {
        let Ok(reply) = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                "/org/freedesktop/systemd1",
                Some("org.freedesktop.systemd1.Manager"),
                "GetUnit",
                &(unit_name,),
            )
            .await
        else {
            return ObservedUnit {
                state: Some(UnitState::Absent),
                ..ObservedUnit::default()
            };
        };

        let Ok(unit_path) = reply.body().deserialize::<OwnedObjectPath>() else {
            return ObservedUnit {
                state: Some(UnitState::Absent),
                ..ObservedUnit::default()
            };
        };

        let active_state = self
            .get_string_prop(&unit_path, "org.freedesktop.systemd1.Unit", "ActiveState")
            .await
            .unwrap_or_default();
        let freezer_state = self
            .get_string_prop(&unit_path, "org.freedesktop.systemd1.Unit", "FreezerState")
            .await
            .unwrap_or_else(|| "running".to_string());

        let state = match active_state.as_str() {
            "active" | "activating" | "deactivating" => {
                if matches!(freezer_state.as_str(), "frozen" | "freezing") {
                    UnitState::Frozen
                } else {
                    UnitState::Running
                }
            }
            _ => UnitState::Absent,
        };

        let mut obs = ObservedUnit {
            state: Some(state),
            ..ObservedUnit::default()
        };

        if state != UnitState::Absent
            && let Some(cgroup) = self
                .get_string_prop(
                    &unit_path,
                    "org.freedesktop.systemd1.Service",
                    "ControlGroup",
                )
                .await
        {
            obs.cgroup = cgroup.clone();
            read_cgroup_metrics(&cgroup, &mut obs);
        }

        obs
    }

    async fn get_string_prop(
        &self,
        path: &OwnedObjectPath,
        interface: &str,
        prop: &str,
    ) -> Option<String> {
        let reply = self
            .conn
            .call_method(
                Some("org.freedesktop.systemd1"),
                path.as_str(),
                Some("org.freedesktop.DBus.Properties"),
                "Get",
                &(interface, prop),
            )
            .await
            .ok()?;
        let val: zbus::zvariant::OwnedValue = reply.body().deserialize().ok()?;
        String::try_from(val).ok()
    }

    async fn wait_for_job(
        &self,
        job_path: &OwnedObjectPath,
        unit_name: &str,
    ) -> Result<(), String> {
        // Poll the job object until systemd removes it (up to 5 minutes for
        // first-boot native abilities & `/run/host/config` activation), then
        // inspect final unit ActiveState.
        for _ in 0..6_000 {
            let exists = self
                .conn
                .call_method(
                    Some("org.freedesktop.systemd1"),
                    job_path.as_str(),
                    Some("org.freedesktop.DBus.Properties"),
                    "Get",
                    &("org.freedesktop.systemd1.Job", "State"),
                )
                .await
                .is_ok();
            if !exists {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Err(format!("timed out waiting for systemd job on {unit_name}"))
    }
}

/// One declared derivation output bind-mounted writable onto its real
/// `/nix/store/<hash>-<name>` path inside an ephemeral build worker while
/// remaining backed by `<worker>/work/.aos-out/<name>` on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralOutputBind {
    /// Derivation output name (for example `"out"`, `"dev"`, `"lib"`).
    pub name: String,
    /// Target real Nix store path (for example `"/nix/store/<32-nixbase32>-pkg"`).
    pub store_path: String,
}

/// Builds the full `systemd-nspawn` argument vector, inserting an optional
/// read-only `/run/host/registry` bind mount right before `--` when
/// `host_registry` refers to an existing host directory, and switching to the
/// `MS_SHARED` `/nix` parent + `/run/host/init` layout whenever a scoped
/// `terrane-fuse` mount is active for `host.id`.
#[must_use]
pub fn build_nspawn_argv(
    nspawn_bin: &str,
    host: &UnitHost,
    spec: &Spec,
    host_registry: Option<&str>,
) -> Vec<String> {
    let scoped_nix = crate::scoped_store::scoped_store_state_path(host.id)
        .is_file()
        .then(|| crate::scoped_store::scoped_nix_parent_dir(host.id));
    build_nspawn_argv_with_options(
        nspawn_bin,
        host,
        spec,
        host_registry,
        scoped_nix.as_deref(),
        &[],
        spec.kvm,
    )
}

/// Builds the full `systemd-nspawn` argument vector with an explicit optional
/// `MS_SHARED` `/nix` parent staging directory for scoped `terrane-fuse`
/// mounts.
#[must_use]
pub fn build_nspawn_argv_with_scoped_nix(
    nspawn_bin: &str,
    host: &UnitHost,
    spec: &Spec,
    host_registry: Option<&str>,
    scoped_nix_parent: Option<&Path>,
) -> Vec<String> {
    build_nspawn_argv_with_options(
        nspawn_bin,
        host,
        spec,
        host_registry,
        scoped_nix_parent,
        &[],
        spec.kvm,
    )
}

/// Builds the full `systemd-nspawn` argument vector with optional scoped
/// `terrane-fuse` `/nix` parent staging, ephemeral `/nix/store/<output>` +
/// `/build` bind mounts, and defense-in-depth `allow_kvm` enforcement.
///
/// When `scoped_nix_parent` is `Some(dir)`:
/// - `--bind-ro=<Store>:/nix/store` (or `--bind=...`) is replaced by
///   `--bind-ro=<dir>:/nix` so `MOVE_MOUNT_BENEATH` reloads on `<dir>/store`
///   propagate atomically into the running container's `/nix/store`.
/// - `--bind-ro=<host.init>` is relocated to `--bind-ro=<host.init>:/run/host/init`
///   and invoked as `/run/host/init` so PID 1 never sits as a submount inside
///   `/nix/store` and cannot detach on `/nix/store` reload.
///
/// When `spec.init_mode == InitMode::Ephemeral` and `ephemeral_output_binds`
/// is non-empty, binds `<work_root>/.aos-build:/build` and each
/// `<work_root>/.aos-out/<name>:<store_path>` writable on top of the read-only
/// `/nix/store` mount.
#[must_use]
pub fn build_nspawn_argv_with_options(
    nspawn_bin: &str,
    host: &UnitHost,
    spec: &Spec,
    host_registry: Option<&str>,
    scoped_nix_parent: Option<&Path>,
    ephemeral_output_binds: &[EphemeralOutputBind],
    allow_kvm: bool,
) -> Vec<String> {
    let mut full_argv = Vec::new();
    full_argv.push(nspawn_bin.to_string());
    full_argv.extend(unit_argv(host, spec));

    // Defense-in-depth: strip `/dev/kvm` bind unless BOTH host policy and spec allow it.
    if !(allow_kvm && spec.kvm) {
        let sep_idx = full_argv
            .iter()
            .position(|arg| arg == "--")
            .unwrap_or(full_argv.len());
        let mut idx = 0;
        let mut end = sep_idx;
        while idx < end {
            if full_argv[idx] == "--bind=/dev/kvm" {
                full_argv.remove(idx);
                end -= 1;
            } else {
                idx += 1;
            }
        }
    }

    if let Some(nix_parent) = scoped_nix_parent {
        let store_path = aos_sandbox_core::layout::Runtime::Store.path(host.id);
        let old_ro = format!("--bind-ro={store_path}:/nix/store");
        let old_rw = format!("--bind={store_path}:/nix/store");
        let new_nix_bind = format!("--bind-ro={}:/nix", nix_parent.display());
        let old_init_bind = format!("--bind-ro={}", host.init);
        let new_init_bind = format!("--bind-ro={}:/run/host/init", host.init);

        let mut nix_bind_idx: Option<usize> = None;
        let mut seen_sep = false;
        for (idx, arg) in full_argv.iter_mut().enumerate() {
            if arg == "--" {
                seen_sep = true;
                continue;
            }
            if !seen_sep {
                if *arg == old_ro || *arg == old_rw {
                    *arg = new_nix_bind.clone();
                    nix_bind_idx = Some(idx);
                } else if *arg == old_init_bind {
                    *arg = new_init_bind.clone();
                }
            } else if *arg == host.init {
                *arg = "/run/host/init".to_string();
            }
        }

        // For systemd-mode containers, `--bind-ro=<nix_parent>:/nix` hides the
        // rootfs's `/nix/var` mountpoint. Bind the sandbox's writable `nix-var`
        // directory onto `/nix/var` right after `--bind-ro=...:/nix` so
        // `/nix/var/nix/db/db.sqlite` remains writable.
        if spec.init_mode == InitMode::Systemd {
            let rw_nix_var = PathBuf::from(run_dir(host.id)).join("rw/nix-var");
            let var_src = if rw_nix_var.is_dir() {
                rw_nix_var
            } else {
                PathBuf::from(sandbox_dir(host.id)).join("nix-var")
            };
            let var_bind = format!("--bind={}:/nix/var", var_src.display());
            if let Some(idx) = nix_bind_idx {
                full_argv.insert(idx + 1, var_bind);
            } else if let Some(sep_idx) = full_argv.iter().position(|arg| arg == "--") {
                full_argv.insert(sep_idx, var_bind);
            }
        }
    }

    if spec.init_mode == InitMode::Ephemeral && !ephemeral_output_binds.is_empty() {
        // Bind the unmapped host `<sandbox>/work/.aos-store` and `.aos-build`
        // directories (already `chown`ed to `guest_root_uid:guest_root_uid` by
        // `prepare_ephemeral_output_binds`). Binding via the ID-mapped `rw/work`
        // mount fails under `systemd-nspawn` because host UID 0 is unmapped in
        // the slot ID-map (`-EOVERFLOW` when creating read-only input mountpoint
        // stubs under `/nix/store`) and on-disk `guest_root_uid` maps to nobody.
        let work_root = PathBuf::from(sandbox_dir(host.id)).join("work");

        let store_work_bind = format!(
            "--bind={}:/nix/store",
            work_root.join(".aos-store").display()
        );
        let input_source_dir = scoped_nix_parent.map_or_else(
            || PathBuf::from(aos_sandbox_core::layout::Runtime::Store.path(host.id)),
            |nix_parent| nix_parent.join("store"),
        );

        // Replace the read-only `/nix/store` (or scoped `/nix`) bind with the
        // worker's writable `<work>/.aos-store:/nix/store` so declared `$out`
        // paths do not pre-exist before the builder creates them (whether as a
        // regular file, symlink, or directory).
        let old_store_ro = format!(
            "--bind-ro={}:/nix/store",
            aos_sandbox_core::layout::Runtime::Store.path(host.id)
        );
        let old_nix_ro =
            scoped_nix_parent.map(|nix_parent| format!("--bind-ro={}:/nix", nix_parent.display()));
        let mut store_bind_idx: Option<usize> = None;
        for (idx, arg) in full_argv.iter_mut().enumerate() {
            if arg == "--" {
                break;
            }
            if *arg == old_store_ro || old_nix_ro.as_deref() == Some(arg.as_str()) {
                *arg = store_work_bind.clone();
                store_bind_idx = Some(idx);
                break;
            }
        }

        let output_bases: std::collections::BTreeSet<&str> = ephemeral_output_binds
            .iter()
            .filter_map(|b| b.store_path.strip_prefix("/nix/store/"))
            .collect();
        let init_base = host
            .init
            .strip_prefix("/nix/store/")
            .and_then(|rest| rest.split('/').next());

        let mut input_entries: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        if let Ok(entries) = fs::read_dir(&input_source_dir) {
            for entry in entries.flatten() {
                let name_os = entry.file_name();
                let Some(name_str) = name_os.to_str() else {
                    continue;
                };
                if name_str.starts_with('.')
                    || output_bases.contains(name_str)
                    || init_base == Some(name_str)
                {
                    continue;
                }
                if fs::symlink_metadata(entry.path())
                    .ok()
                    .is_some_and(|m| m.file_type().is_symlink())
                {
                    continue;
                }
                input_entries.insert(name_str.to_string());
            }
        }
        for root in &spec.roots {
            if let Some(base) = root.strip_prefix("/nix/store/")
                && !base.is_empty()
                && !base.contains('/')
                && !base.starts_with('.')
                && !output_bases.contains(base)
                && init_base != Some(base)
            {
                let src = input_source_dir.join(base);
                let is_symlink = fs::symlink_metadata(&src)
                    .ok()
                    .is_some_and(|m| m.file_type().is_symlink());
                if !is_symlink {
                    input_entries.insert(base.to_string());
                }
            }
        }

        let mut extra_binds = Vec::with_capacity(2 + input_entries.len());
        if store_bind_idx.is_none() {
            extra_binds.push(store_work_bind);
        }
        extra_binds.push(format!(
            "--bind={}:/build",
            work_root.join(".aos-build").display()
        ));
        for entry in input_entries {
            extra_binds.push(format!(
                "--bind-ro={}:/nix/store/{entry}",
                input_source_dir.join(&entry).display()
            ));
        }

        let insert_at = store_bind_idx
            .map(|idx| idx + 1)
            .or_else(|| full_argv.iter().position(|arg| arg == "--"));
        if let Some(pos) = insert_at {
            for (offset, bind_arg) in extra_binds.into_iter().enumerate() {
                full_argv.insert(pos + offset, bind_arg);
            }
        } else {
            full_argv.extend(extra_binds);
        }
    }

    if let Some(dir) = host_registry
        && !dir.is_empty()
        && Path::new(dir).is_dir()
    {
        let bind_arg = format!("--bind-ro={dir}:/run/host/registry");
        if let Some(sep_idx) = full_argv.iter().position(|arg| arg == "--") {
            full_argv.insert(sep_idx, bind_arg);
        } else {
            full_argv.push(bind_arg);
        }
    }

    full_argv
}

fn read_cgroup_metrics(cgroup: &str, obs: &mut ObservedUnit) {
    let rel = cgroup.trim_start_matches('/');
    let base = Path::new("/sys/fs/cgroup").join(rel);

    obs.memory_current = read_u64_file(&base.join("memory.current")).unwrap_or(0);
    obs.memory_peak = read_u64_file(&base.join("memory.peak")).unwrap_or(0);
    obs.tasks_current = read_u64_file(&base.join("pids.current")).unwrap_or(0);

    if let Ok(cpu_stat) = fs::read_to_string(base.join("cpu.stat")) {
        for line in cpu_stat.lines() {
            if let Some(val) = line.strip_prefix("usage_usec ") {
                obs.cpu_usage = val.trim().parse().unwrap_or(0);
            } else if let Some(val) = line.strip_prefix("throttled_usec ") {
                obs.cpu_throttled = val.trim().parse().unwrap_or(0);
            }
        }
    }

    if let Ok(mem_events) = fs::read_to_string(base.join("memory.events")) {
        for line in mem_events.lines() {
            if let Some(val) = line.strip_prefix("oom_kill ") {
                obs.oom_kills = val.trim().parse().unwrap_or(0);
            }
        }
    }
}

fn read_u64_file(path: &Path) -> io::Result<u64> {
    let raw = fs::read_to_string(path)?;
    raw.trim()
        .parse::<u64>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_sandbox_core::nesting::NestingSpec;
    use aos_sandbox_core::spec::{Limits, Network};

    #[test]
    fn build_nspawn_argv_relocates_init_and_binds_shared_nix_parent_for_scoped_fuse() {
        let host = UnitHost {
            id: 7,
            slot: 1,
            uid_base: 1_048_576,
            init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
        };
        let mut spec = Spec {
            version: 1,
            name: "scoped".to_string(),
            base: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-base".to_string(),
            roots: Vec::new(),
            attachments: Vec::new(),
            caches: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            network: Network::default(),
            limits: Limits {
                memory: 536_870_912,
                cpu: 200,
                tasks: 256,
                disk: 536_870_912,
            },
            fuse: false,
            kvm: false,
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            nesting: NestingSpec {
                build_broker: true,
                ..NestingSpec::default()
            },
            init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        };

        // Standard mode retains `/nix/store` bind and host init store path.
        let standard =
            build_nspawn_argv_with_scoped_nix("systemd-nspawn", &host, &spec, None, None);
        assert!(standard.contains(&"--bind-ro=/run/aos-sandbox/7/store:/nix/store".to_string()));
        assert!(standard.contains(&format!("--bind-ro={}", host.init)));
        assert_eq!(standard.last(), Some(&host.init));

        // Scoped FUSE + Systemd mode binds writable `nix-var` onto `/nix/var` right after `/nix`.
        let scoped_systemd = build_nspawn_argv_with_scoped_nix(
            "systemd-nspawn",
            &host,
            &spec,
            None,
            Some(Path::new("/run/aos-sandbox/7/nix")),
        );
        let nix_pos = scoped_systemd
            .iter()
            .position(|a| a == "--bind-ro=/run/aos-sandbox/7/nix:/nix")
            .unwrap();
        let var_pos = scoped_systemd
            .iter()
            .position(|a| a.starts_with("--bind=") && a.ends_with("/nix-var:/nix/var"))
            .unwrap();
        assert_eq!(var_pos, nix_pos + 1);

        // Scoped FUSE + Ephemeral mode binds MS_SHARED `/run/aos-sandbox/7/nix:/nix`,
        // omits `/nix/var`, and relocates init to `/run/host/init`.
        spec.init_mode = aos_sandbox_core::spec::InitMode::Ephemeral;
        let scoped = build_nspawn_argv_with_scoped_nix(
            "systemd-nspawn",
            &host,
            &spec,
            None,
            Some(Path::new("/run/aos-sandbox/7/nix")),
        );
        assert!(scoped.contains(&"--bind-ro=/run/aos-sandbox/7/nix:/nix".to_string()));
        assert!(!scoped.iter().any(|a| a.ends_with(":/nix/store")));
        assert!(!scoped.iter().any(|a| a.ends_with(":/nix/var")));
        assert!(scoped.contains(&format!("--bind-ro={}:/run/host/init", host.init)));
        assert_eq!(
            &scoped[scoped.len() - 3..],
            &["--", "/run/host/init", "--ephemeral"]
        );
    }

    #[test]
    fn build_nspawn_argv_with_options_stages_real_store_outputs_and_gates_kvm() {
        let host = UnitHost {
            id: 11,
            slot: 2,
            uid_base: 1_048_576,
            init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
        };
        let mut spec = Spec {
            version: 1,
            name: "wrk".to_string(),
            base: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-base".to_string(),
            roots: vec!["/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-input-dep".to_string()],
            attachments: Vec::new(),
            caches: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            network: Network::default(),
            limits: Limits {
                memory: 536_870_912,
                cpu: 200,
                tasks: 256,
                disk: 536_870_912,
            },
            fuse: false,
            kvm: true,
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            nesting: NestingSpec::default(),
            init_mode: InitMode::Ephemeral,
        };
        let binds = vec![
            EphemeralOutputBind {
                name: "out".to_string(),
                store_path: "/nix/store/cccccccccccccccccccccccccccccccc-hello".to_string(),
            },
            EphemeralOutputBind {
                name: "dev".to_string(),
                store_path: "/nix/store/dddddddddddddddddddddddddddddddd-hello-dev".to_string(),
            },
        ];

        // Host policy denies KVM -> `--bind=/dev/kvm` stripped even if `spec.kvm == true`.
        let denied_kvm = build_nspawn_argv_with_options(
            "systemd-nspawn",
            &host,
            &spec,
            None,
            None,
            &binds,
            false,
        );
        assert!(!denied_kvm.contains(&"--bind=/dev/kvm".to_string()));
        assert!(
            denied_kvm
                .iter()
                .any(|a| a.ends_with("/.aos-store:/nix/store"))
        );
        assert!(denied_kvm.iter().any(|a| a.ends_with("/.aos-build:/build")));
        assert!(denied_kvm.iter().any(|a| {
            a == "--bind-ro=/run/aos-sandbox/11/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-input-dep:/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-input-dep"
        }));
        // Declared `$out` paths must NOT be pre-bound as mountpoints.
        assert!(!denied_kvm.iter().any(|a| {
            a.contains("cccccccccccccccccccccccccccccccc-hello")
                || a.contains("dddddddddddddddddddddddddddddddd-hello-dev")
        }));

        // Host policy allows KVM -> `--bind=/dev/kvm` retained.
        let allowed_kvm = build_nspawn_argv_with_options(
            "systemd-nspawn",
            &host,
            &spec,
            None,
            None,
            &binds,
            true,
        );
        assert!(allowed_kvm.contains(&"--bind=/dev/kvm".to_string()));

        // Systemd mode ignores ephemeral output binds.
        spec.init_mode = InitMode::Systemd;
        let systemd_argv = build_nspawn_argv_with_options(
            "systemd-nspawn",
            &host,
            &spec,
            None,
            None,
            &binds,
            false,
        );
        assert!(!systemd_argv.iter().any(|a| a.ends_with(":/build")));
    }
}
