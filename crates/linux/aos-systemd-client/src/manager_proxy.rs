//! Hand-written zbus proxy traits for `org.freedesktop.systemd1`.
//!
//! No `zbus-xmlgen` build dependency, no codegen step — the surface we use is
//! narrow and inlining the `#[proxy]` traits keeps the diff reviewable.
//!
//! Signatures verified against current systemd source at
//! `src/core/dbus-manager.c`:
//!   - `JobRemoved` = `(u id, o job, s unit, s result)`  (:3448-3450)
//!   - `Reexecute`  is `SD_BUS_VTABLE_METHOD_NO_REPLY`     (:3252)
//!   - `Subscribe` semantics (API-bus peers get no signals until subscribed)
//!     (:1376-1410, `method_subscribe`)

use zbus::zvariant::OwnedObjectPath;

/// `org.freedesktop.systemd1.Manager`.
#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
pub trait Manager {
    /// Opt this API-bus peer into receiving manager signals (`JobRemoved`);
    /// without it systemd sends none.
    fn subscribe(&self) -> zbus::Result<()>;

    /// Enqueue a start job for `name`; returns the job object path.
    /// `mode` is a systemd job mode (`"replace"`, `"isolate"`, ...).
    fn start_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueue a stop job for `name`; returns the job object path.
    fn stop_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueue a restart job for `name`; returns the job object path.
    fn restart_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueue a reload job for `name`; returns the job object path.
    fn reload_unit(&self, name: &str, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// `Manager.Reload()` — the D-Bus equivalent of `systemctl daemon-reload`.
    fn reload(&self) -> zbus::Result<()>;

    /// Re-execute systemd (PID 1). Declared `no_reply` because systemd marks
    /// it `SD_BUS_VTABLE_METHOD_NO_REPLY` (dbus-manager.c:3252) — without the
    /// annotation zbus would block forever awaiting a reply that is
    /// contractually never sent.
    #[zbus(no_reply)]
    fn reexecute(&self) -> zbus::Result<()>;

    /// Resolve a unit name to its object path; fails with `NoSuchUnit`
    /// if the unit is not currently loaded.
    fn get_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;
    /// Loads a unit definition without starting it and returns its object path.
    fn load_unit(&self, name: &str) -> zbus::Result<OwnedObjectPath>;

    /// `JobRemoved` signal: a job finished; `result` is its terminal
    /// label (`"done"`, `"failed"`, `"timeout"`, ...).
    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: OwnedObjectPath,
        unit: String,
        result: String,
    ) -> zbus::Result<()>;
}

/// `org.freedesktop.systemd1.Unit` — built per-path off a dynamic object path
/// returned by `get_unit` / `load_unit`.
#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Unit",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Unit {
    /// Enqueues a start job for this exact unit object.
    fn start(&self, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueues a stop job for this exact unit object.
    fn stop(&self, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueues a restart job for this exact unit object.
    fn restart(&self, mode: &str) -> zbus::Result<OwnedObjectPath>;
    /// Enqueues a reload job for this exact unit object.
    fn reload(&self, mode: &str) -> zbus::Result<OwnedObjectPath>;

    /// Canonical unit name, including its type suffix.
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    /// High-level activation state (`"active"`, `"failed"`, ...).
    #[zbus(property)]
    fn active_state(&self) -> zbus::Result<String>;
    /// Filesystem path of the unit's fragment (its main unit file).
    #[zbus(property)]
    fn fragment_path(&self) -> zbus::Result<String>;
    /// Filesystem paths of all loaded unit drop-ins.
    #[zbus(property)]
    fn drop_in_paths(&self) -> zbus::Result<Vec<String>>;
    /// Whether systemd has detected unit files newer than its loaded state.
    #[zbus(property)]
    fn need_daemon_reload(&self) -> zbus::Result<bool>;
    /// Documentation references parsed into the manager's loaded unit object.
    #[zbus(property)]
    fn documentation(&self) -> zbus::Result<Vec<String>>;
}

/// `org.freedesktop.systemd1.Service` — per-path, for `.service` units only.
#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Service",
    default_service = "org.freedesktop.systemd1"
)]
pub trait Service {
    /// Cgroup containing the live processes of this service.
    #[zbus(property)]
    fn control_group(&self) -> zbus::Result<String>;
}
