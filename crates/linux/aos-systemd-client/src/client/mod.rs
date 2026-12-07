//! `PinnedSystemdManager` — a typed async client for `org.freedesktop.systemd1`
//! pinned to a single D-Bus service owner incarnation.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

use crate::error::{Error, Result, is_no_such_unit};
use crate::manager_proxy::{ManagerProxy, ServiceProxy, UnitProxy};

const SYSTEMD_ALREADY_SUBSCRIBED: &str = "org.freedesktop.systemd1.AlreadySubscribed";
const PINNED_COMPLETION_LIMIT: usize = 1_024;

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
    bus_id: String,
    owner: String,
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

#[derive(Default)]
struct PinnedJobRegistry {
    /// Awaiters grouped by job path. systemd may merge concurrent requests and
    /// return the same path to each caller, so one completion wakes the group.
    waiters: BTreeMap<String, BTreeMap<u64, oneshot::Sender<JobResult>>>,
    /// Results that raced ahead of one or more outstanding method replies.
    completed: BTreeMap<String, JobResult>,
    /// Calls whose method reply has not exposed the job path yet.
    active_submissions: usize,
    /// Total lifecycle calls holding one bounded registry reservation.
    pending_calls: usize,
    next_waiter_id: u64,
    closed: bool,
    /// Set when unrelated signals exhaust the bounded early-completion map.
    overflowed: bool,
}

struct PinnedSubmission {
    jobs: Arc<Mutex<PinnedJobRegistry>>,
    before_reply: bool,
    waiter: Option<(String, u64)>,
    pending: bool,
}

enum PinnedRegistration {
    Completed(JobResult),
    Pending(oneshot::Receiver<JobResult>),
}

impl PinnedSubmission {
    fn begin(jobs: &Arc<Mutex<PinnedJobRegistry>>) -> Result<Self> {
        let mut registry = lock_pinned_registry(jobs);
        if registry.overflowed {
            return Err(Error::JobCompletionOverflow);
        }
        if registry.closed {
            return Err(Error::JobSenderDropped("manager signal stream".to_string()));
        }
        if registry.pending_calls >= PINNED_COMPLETION_LIMIT {
            return Err(Error::JobCompletionOverflow);
        }
        registry.pending_calls += 1;
        registry.active_submissions += 1;

        Ok(Self {
            jobs: Arc::clone(jobs),
            before_reply: true,
            waiter: None,
            pending: true,
        })
    }

    fn register(&mut self, path_key: &str) -> Result<PinnedRegistration> {
        let mut registry = lock_pinned_registry(&self.jobs);
        registry.active_submissions = registry.active_submissions.saturating_sub(1);
        self.before_reply = false;

        if registry.overflowed {
            return Err(Error::JobCompletionOverflow);
        }
        if let Some(result) = registry.completed.get(path_key).cloned() {
            if registry.active_submissions == 0 {
                registry.completed.clear();
            }
            registry.pending_calls = registry.pending_calls.saturating_sub(1);
            self.pending = false;
            return Ok(PinnedRegistration::Completed(result));
        }
        if registry.closed {
            return Err(Error::JobSenderDropped(path_key.to_string()));
        }
        if registry.active_submissions == 0 {
            registry.completed.clear();
        }

        let waiter_id = registry.next_waiter_id;
        registry.next_waiter_id = registry
            .next_waiter_id
            .checked_add(1)
            .ok_or(Error::JobCompletionOverflow)?;
        let (sender, receiver) = oneshot::channel();
        registry
            .waiters
            .entry(path_key.to_string())
            .or_default()
            .insert(waiter_id, sender);
        self.waiter = Some((path_key.to_string(), waiter_id));

        Ok(PinnedRegistration::Pending(receiver))
    }

    fn finish(&mut self) {
        let mut registry = lock_pinned_registry(&self.jobs);
        registry.pending_calls = registry.pending_calls.saturating_sub(1);
        self.waiter = None;
        self.pending = false;
    }
}

impl Drop for PinnedSubmission {
    fn drop(&mut self) {
        if self.pending {
            let mut registry = lock_pinned_registry(&self.jobs);
            if self.before_reply {
                registry.active_submissions = registry.active_submissions.saturating_sub(1);
            }
            if let Some((path, waiter_id)) = self.waiter.take()
                && let Some(waiters) = registry.waiters.get_mut(&path)
            {
                waiters.remove(&waiter_id);
                if waiters.is_empty() {
                    registry.waiters.remove(&path);
                }
            }
            registry.pending_calls = registry.pending_calls.saturating_sub(1);
            if registry.active_submissions == 0 {
                registry.completed.clear();
            }
        }
    }
}

/// A listener-free capability for one caller-selected systemd bus.
///
/// The connection itself fixes the manager scope. Native catalogs retain this
/// capability and create bounded unique-owner pins from it; they never replace
/// a supplied user, container, or initrd transport with the host system bus.
#[derive(Clone)]
pub struct SystemdManagerConnection {
    conn: zbus::Connection,
}

/// A lifecycle client bound to one exact systemd service owner.
///
/// Calls are addressed to the owner's D-Bus unique name, and job completion
/// signals flow into a registry owned only by this pin. This keeps an unrelated
/// `JobRemoved` from a replacement manager from completing an earlier call
/// that happened to receive the same object path.
pub struct PinnedSystemdManager {
    conn: zbus::Connection,
    incarnation: ManagerIncarnation,
    manager: ManagerProxy<'static>,
    jobs: Arc<Mutex<PinnedJobRegistry>>,
    job_task: JoinHandle<()>,
}

impl PinnedSystemdManager {
    /// Opens the host system bus and pins its current systemd manager owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the system bus is unavailable or the manager cannot
    /// be identified, subscribed, and rechecked on the new connection.
    pub async fn connect() -> Result<Self> {
        SystemdManagerConnection::system().await?.pin().await
    }

    /// Pins the current systemd manager on a caller-supplied bus connection.
    ///
    /// The connection must be attached to a real D-Bus broker because manager
    /// identity uses the bus GUID and unique-name owner.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager cannot be identified, subscribed, or
    /// rechecked on the supplied connection.
    pub async fn from_connection(conn: zbus::Connection) -> Result<Self> {
        let incarnation = read_manager_incarnation(&conn).await?;
        let manager = ManagerProxy::builder(&conn)
            .destination(incarnation.owner.clone())?
            .build()
            .await?;

        // Subscription state belongs to this bus connection and manager
        // process, not to the proxy object. Addressing Subscribe to the unique
        // owner proves which process accepted it and keeps replacement owners
        // outside this pin's signal stream.
        if let Err(error) = manager.subscribe().await
            && !is_already_subscribed(&error)
        {
            return Err(error.into());
        }

        let mut job_removed = manager.receive_job_removed().await?;
        let jobs = Arc::new(Mutex::new(PinnedJobRegistry::default()));
        let jobs_for_task = Arc::clone(&jobs);
        let job_task = tokio::spawn(async move {
            while let Some(signal) = job_removed.next().await {
                let Ok(args) = signal.args() else { continue };
                let path_key = args.job.as_str().to_owned();
                let result = JobResult::from_systemd(&args.result);
                route_pinned_completion(&jobs_for_task, path_key, result);
            }

            let mut registry = lock_pinned_registry(&jobs_for_task);
            registry.closed = true;
            registry.waiters.clear();
        });

        let pinned = Self {
            conn,
            incarnation,
            manager,
            jobs,
            job_task,
        };
        pinned.ensure_current().await?;
        Ok(pinned)
    }

    /// Returns the bus and manager identity held by this pin.
    #[must_use]
    pub fn incarnation(&self) -> &ManagerIncarnation {
        &self.incarnation
    }

    /// Loads one exact unit definition without starting the unit.
    ///
    /// This is a preparation operation for a newly published unit after a
    /// daemon reload. The returned identity is the loaded object path, and the
    /// unit's canonical `Id` must equal `name` so aliases cannot acquire
    /// lifecycle authority.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager incarnation changed, systemd cannot
    /// load the unit, or the requested name resolves as an alias.
    pub async fn load_unit(&self, name: &str) -> Result<String> {
        self.ensure_current().await?;
        let path = self.manager.load_unit(name).await?;
        let identity = path.as_str().to_string();
        let unit = UnitProxy::builder(&self.conn)
            .destination(self.incarnation.owner.clone())?
            .path(path)?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let canonical_name = unit.id().await?;
        if canonical_name != name {
            return Err(Error::UnitAlias {
                requested: name.to_string(),
                canonical: canonical_name,
            });
        }
        Ok(identity)
    }

    /// Reloads manager configuration through this exact manager incarnation.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager changes before or during the reload,
    /// or when systemd rejects the request.
    pub async fn daemon_reload(&self) -> Result<()> {
        self.ensure_current().await?;
        self.manager.reload().await?;
        self.ensure_current().await
    }

    /// Requests re-execution of this exact manager incarnation.
    ///
    /// The systemd D-Bus method intentionally has no reply. Callers must drop
    /// this pin and establish a new one, then prove that its incarnation differs
    /// before treating the re-execution as complete.
    ///
    /// # Errors
    ///
    /// Returns an error when the manager changed before the request or rejects
    /// the no-reply call.
    pub async fn reexecute(&self) -> Result<()> {
        self.ensure_current().await?;
        self.manager.reexecute().await?;
        Ok(())
    }

    /// Starts a unit through the pinned owner and awaits its exact job result.
    ///
    /// # Errors
    ///
    /// Returns an error if the manager incarnation changed, the call fails, or
    /// the pinned signal stream closes before the job result arrives.
    pub async fn start_unit(&self, name: &str) -> Result<JobOutcome> {
        self.ensure_current().await?;
        let submission = self.begin_submission()?;
        let path = self.manager.start_unit(name, "replace").await?;
        self.await_submission(submission, path).await
    }

    /// Stops a unit through the pinned owner and awaits its exact job result.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`PinnedSystemdManager::start_unit`].
    pub async fn stop_unit(&self, name: &str) -> Result<JobOutcome> {
        self.ensure_current().await?;
        let submission = self.begin_submission()?;
        let path = self.manager.stop_unit(name, "replace").await?;
        self.await_submission(submission, path).await
    }

    /// Restarts a unit through the pinned owner and awaits its exact job result.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`PinnedSystemdManager::start_unit`].
    pub async fn restart_unit(&self, name: &str) -> Result<JobOutcome> {
        self.ensure_current().await?;
        let submission = self.begin_submission()?;
        let path = self.manager.restart_unit(name, "replace").await?;
        self.await_submission(submission, path).await
    }

    /// Reloads a unit through the pinned owner and awaits its exact job result.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`PinnedSystemdManager::start_unit`].
    pub async fn reload_unit(&self, name: &str) -> Result<JobOutcome> {
        self.ensure_current().await?;
        let submission = self.begin_submission()?;
        let path = self.manager.reload_unit(name, "replace").await?;
        self.await_submission(submission, path).await
    }

    /// Starts one canonical unit after rechecking its admission-qualified identity.
    ///
    /// # Errors
    ///
    /// Returns an error if `name` is an alias, the unit object changed since
    /// admission, the manager incarnation changed, or the job does not complete.
    pub async fn start_unit_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<JobOutcome> {
        let unit = self.exact_unit(name, expected_identity).await?;
        let submission = self.begin_submission()?;
        let path = unit.start("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Starts one canonical unit after rechecking its object and loaded revision.
    ///
    /// `expected_revision` is the semantic revision encoded by the canonical
    /// AOS `file:` receipt URI in the unit's parsed `Documentation=` property.
    ///
    /// # Errors
    ///
    /// Returns an error if the unit identity or loaded revision changed, the
    /// revision marker is missing or ambiguous, or the job does not complete.
    pub async fn start_unit_exact_revision(
        &self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<JobOutcome> {
        let unit = self
            .exact_unit_revision(name, expected_identity, expected_revision)
            .await?;
        let submission = self.begin_submission()?;
        let path = unit.start("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Starts one canonical unit only when its loaded definition is current.
    ///
    /// # Errors
    ///
    /// Returns an error if the unit identity changed, systemd reports that a
    /// daemon reload is needed, or the job does not complete.
    pub async fn start_unit_exact_current(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<JobOutcome> {
        let unit = self.exact_unit(name, expected_identity).await?;
        if unit.need_daemon_reload().await? {
            return Err(Error::UnitNeedsDaemonReload {
                unit: name.to_string(),
            });
        }
        let submission = self.begin_submission()?;
        let path = unit.start("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Stops one canonical unit after rechecking its admission-qualified identity.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`].
    pub async fn stop_unit_exact(&self, name: &str, expected_identity: &str) -> Result<JobOutcome> {
        let unit = self.exact_unit(name, expected_identity).await?;
        let submission = self.begin_submission()?;
        let path = unit.stop("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Stops one canonical unit after rechecking its object and loaded revision.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact_revision`].
    pub async fn stop_unit_exact_revision(
        &self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<JobOutcome> {
        let unit = self
            .exact_unit_revision(name, expected_identity, expected_revision)
            .await?;
        let submission = self.begin_submission()?;
        let path = unit.stop("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Restarts one canonical unit after rechecking its admission-qualified identity.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`].
    pub async fn restart_unit_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<JobOutcome> {
        let unit = self.exact_unit(name, expected_identity).await?;
        let submission = self.begin_submission()?;
        let path = unit.restart("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Restarts one canonical unit after rechecking its object and loaded revision.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact_revision`].
    pub async fn restart_unit_exact_revision(
        &self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<JobOutcome> {
        let unit = self
            .exact_unit_revision(name, expected_identity, expected_revision)
            .await?;
        let submission = self.begin_submission()?;
        let path = unit.restart("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Reloads one canonical unit after rechecking its admission-qualified identity.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact`].
    pub async fn reload_unit_exact(
        &self,
        name: &str,
        expected_identity: &str,
    ) -> Result<JobOutcome> {
        let unit = self.exact_unit(name, expected_identity).await?;
        let submission = self.begin_submission()?;
        let path = unit.reload("replace").await?;
        self.await_submission(submission, path).await
    }

    /// Reloads one canonical unit after rechecking its object and loaded revision.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::start_unit_exact_revision`].
    pub async fn reload_unit_exact_revision(
        &self,
        name: &str,
        expected_identity: &str,
        expected_revision: &str,
    ) -> Result<JobOutcome> {
        let unit = self
            .exact_unit_revision(name, expected_identity, expected_revision)
            .await?;
        let submission = self.begin_submission()?;
        let path = unit.reload("replace").await?;
        self.await_submission(submission, path).await
    }

}

mod units;
#[cfg(test)]
mod pinned_tests;

use units::*;
