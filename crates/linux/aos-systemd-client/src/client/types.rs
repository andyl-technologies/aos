//! Public value types for systemd job results, unit active states, and manager
//! incarnations.

use zbus::zvariant::OwnedObjectPath;

/// Classification of a systemd job's terminal `result`, per the `job_result`
/// table in systemd's `src/core/job.h`. We name only the four cases
/// switch-to-configuration-ng classifies explicitly; everything else
/// (`canceled`, `skipped`, `assert`, `frozen`, …) lands in `Unknown` with the
/// raw label preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobResult {
    /// The job completed successfully (`"done"`).
    Done,
    /// The job failed (`"failed"`).
    Failed,
    /// The job hit its timeout (`"timeout"`).
    Timeout,
    /// A dependency of the job failed (`"dependency"`).
    Dependency,
    /// Any other terminal result, with the raw systemd label preserved.
    Unknown(String),
}

impl JobResult {
    /// Parse a systemd `result` string.
    pub fn from_systemd(s: &str) -> Self {
        match s {
            "done" => Self::Done,
            "failed" => Self::Failed,
            "timeout" => Self::Timeout,
            "dependency" => Self::Dependency,
            other => Self::Unknown(other.to_string()),
        }
    }

    /// The systemd label for this result (round-trips `from_systemd`).
    pub fn label(&self) -> &str {
        match self {
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Timeout => "timeout",
            Self::Dependency => "dependency",
            Self::Unknown(s) => s,
        }
    }

    /// Whether the job completed successfully.
    pub fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }
}

impl serde::Serialize for JobResult {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

/// The outcome of a unit lifecycle operation: the submitted job's object path
/// plus its classified terminal result.
#[derive(Debug, Clone)]
pub struct JobOutcome {
    /// Object path of the job systemd enqueued for the operation.
    pub job_path: OwnedObjectPath,
    /// Classified terminal result from the job's `JobRemoved` signal.
    pub result: JobResult,
}

/// Classifies a unit's exact systemd `ActiveState` while preserving new labels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnitActiveState {
    /// The unit is fully active.
    Active,
    /// The unit is active while reloading its configuration.
    Reloading,
    /// The unit is fully inactive.
    Inactive,
    /// The unit entered a failed state.
    Failed,
    /// The unit is still activating.
    Activating,
    /// The unit is still deactivating.
    Deactivating,
    /// The unit is in systemd's maintenance state.
    Maintenance,
    /// The unit is refreshing its state.
    Refreshing,
    /// The manager returned an unrecognized future state.
    Unknown(String),
}

impl UnitActiveState {
    /// Classifies one raw systemd `ActiveState` label without discarding it.
    #[must_use]
    pub fn from_systemd(state: &str) -> Self {
        match state {
            "active" => Self::Active,
            "reloading" => Self::Reloading,
            "inactive" => Self::Inactive,
            "failed" => Self::Failed,
            "activating" => Self::Activating,
            "deactivating" => Self::Deactivating,
            "maintenance" => Self::Maintenance,
            "refreshing" => Self::Refreshing,
            other => Self::Unknown(other.to_string()),
        }
    }

    /// Returns the exact systemd label represented by this state.
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::Active => "active",
            Self::Reloading => "reloading",
            Self::Inactive => "inactive",
            Self::Failed => "failed",
            Self::Activating => "activating",
            Self::Deactivating => "deactivating",
            Self::Maintenance => "maintenance",
            Self::Refreshing => "refreshing",
            Self::Unknown(state) => state,
        }
    }

    /// Reports whether the unit is fully active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Identifies one system bus lifetime and the exact systemd service owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagerIncarnation {
    pub(super) bus_id: String,
    pub(super) owner: String,
}

impl ManagerIncarnation {
    /// Returns the D-Bus GUID identifying this bus lifetime.
    #[must_use]
    pub fn bus_id(&self) -> &str {
        &self.bus_id
    }

    /// Returns systemd's unique service owner within the bus lifetime.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns an opaque durable token suitable for provider assignment identity.
    #[must_use]
    pub fn token(&self) -> String {
        format!("bus:{};owner:{}", self.bus_id, self.owner)
    }
}
