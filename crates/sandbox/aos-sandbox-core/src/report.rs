//! Phase observation, live status reporting, and audit journal formatting (`Sandbox.Report`).

use serde::{Deserialize, Serialize};

use crate::layout::unit;
use crate::lifecycle::Phase;
use crate::wire::WireResult;

/// Fixed `MESSAGE_ID` attached to every daemon audit record.
pub const MESSAGE_ID: &str = "5a0c0e9d2b7f4a51a3d68e1c7f209b44";

/// Trusted journald match fields verifying a record came from root's `aos-sandboxd.service`.
pub const TRUSTED_MATCH: [(&str, &str); 2] =
    [("_SYSTEMD_UNIT", "aos-sandboxd.service"), ("_UID", "0")];

/// Observed state of a sandbox's systemd unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitState {
    /// Unit absent, inactive, or failed.
    Absent,
    /// Unit active/activating/deactivating and cgroup running/thawing.
    Running,
    /// Unit active and cgroup frozen/freezing.
    Frozen,
}

/// Derives a sandbox's lifecycle [`Phase`] from directory existence and unit state.
#[must_use]
pub const fn observe_phase(directory_exists: bool, unit_state: UnitState) -> Phase {
    match (directory_exists, unit_state) {
        (false, _) => Phase::Removed,
        (true, UnitState::Absent) => Phase::Stopped,
        (true, UnitState::Running) => Phase::Running,
        (true, UnitState::Frozen) => Phase::Frozen,
    }
}

/// Host resource left behind when no unit exists (after an interrupted start/stop).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Residue {
    /// Leftover rootfs mount.
    Rootfs,
    /// Leftover network namespace or firewall chain.
    Net,
    /// Leftover store staging mounts.
    Store,
    /// Leftover attachment staging mounts.
    Binds,
    /// Leftover published port unit.
    Publish,
}

/// Live sandbox status computed at query time (`status` reply).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// Numeric sandbox ID.
    pub id: u64,
    /// Owner-unique sandbox label.
    pub name: String,
    /// Immutable owner UID.
    pub owner: u32,
    /// Observed lifecycle phase.
    pub phase: Phase,
    /// Allocated slot index.
    pub slot: u64,
    /// Whether another request currently holds the sandbox's exclusive lock.
    pub busy: bool,
    /// Systemd service unit name (`Layout.unit`).
    pub unit: String,
    /// First host UID mapped into the sandbox's user namespace.
    pub uid_first: u64,
    /// Assigned XFS project ID.
    pub project: u64,
    /// Sandbox IPv4 address (dotted quad).
    pub address: String,
    /// Current cgroup memory usage in bytes.
    pub memory_current: u64,
    /// Peak cgroup memory usage in bytes.
    pub memory_peak: u64,
    /// Configured memory limit in bytes.
    pub memory_max: u64,
    /// Cumulative CPU time used in microseconds.
    pub cpu_usage: u64,
    /// Cumulative CPU throttled time in microseconds.
    pub cpu_throttled: u64,
    /// Current cgroup task count.
    pub tasks_current: u64,
    /// Configured tasks limit.
    pub tasks_max: u64,
    /// Current XFS project disk usage in bytes.
    pub disk_used: u64,
    /// Configured XFS project quota in bytes.
    pub disk_quota: u64,
    /// OOM kills recorded since the unit started.
    pub oom_kills: u64,
    /// Configured Nix store roots.
    pub roots: Vec<String>,
    /// Existing snapshot names.
    pub snapshots: Vec<String>,
    /// Existing export names.
    pub exports: Vec<String>,
    /// Configured attachment names.
    pub attachments: Vec<String>,
    /// Any host residue found while no unit is running.
    pub residue: Vec<Residue>,
}

impl Status {
    /// Returns whether the sandbox has reached or exceeded its disk quota.
    #[must_use]
    pub const fn disk_full(&self) -> bool {
        self.disk_used >= self.disk_quota
    }
}

/// Structured audit record emitted to the `aos-audit` journal namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Request verb (`Wire.Request.verb` or `"invalid"`).
    pub verb: String,
    /// Target sandbox ID, if any.
    pub sandbox: Option<u64>,
    /// Kernel-reported client UID (`SO_PEERCRED`).
    pub peer_uid: u32,
    /// Kernel-reported client PID (`SO_PEERCRED`).
    pub peer_pid: u32,
    /// Pre-mutation authorization/validation outcome.
    pub result: WireResult,
    /// Newly created sandbox ID for `create` or `fork`.
    pub created: Option<u64>,
    /// Single non-secret detail token (e.g., `argv[0]`, snapshot name).
    pub detail: Option<String>,
}

impl AuditRecord {
    /// Formats the untrusted journal fields sent by `aos-sandboxd`.
    ///
    /// None of these field names begin with `_`, so journald's trusted
    /// sender-identity fields remain strictly kernel-attributed.
    #[must_use]
    pub fn fields(&self) -> Vec<(String, String)> {
        let result_name = self.result.name();
        let mut fields = vec![
            ("MESSAGE_ID".to_string(), MESSAGE_ID.to_string()),
            ("PRIORITY".to_string(), "5".to_string()),
            (
                "MESSAGE".to_string(),
                format!("aos-sandbox {}: {result_name}", self.verb),
            ),
            ("AOS_OP".to_string(), self.verb.clone()),
            ("AOS_RESULT".to_string(), result_name.to_string()),
            ("AOS_PEER_UID".to_string(), self.peer_uid.to_string()),
            ("AOS_PEER_PID".to_string(), self.peer_pid.to_string()),
        ];

        if let Some(id) = self.sandbox {
            fields.push(("AOS_SANDBOX".to_string(), id.to_string()));
        }
        if let Some(created) = self.created {
            fields.push(("AOS_CREATED".to_string(), created.to_string()));
        }
        if let Some(detail) = &self.detail {
            fields.push(("AOS_DETAIL".to_string(), detail.clone()));
        }

        fields
    }
}

/// Journal match selecting one sandbox's console entries in namespace `aos-sandbox`.
#[must_use]
pub fn console_match(id: u64) -> (String, String) {
    ("_SYSTEMD_UNIT".to_string(), unit(id))
}
