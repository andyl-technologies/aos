//! `PinnedSystemdManager` — a typed async client for `org.freedesktop.systemd1`
//! pinned to a single D-Bus service owner incarnation.
//!
//! - [`types`] defines the public job result, active state, and incarnation types.
//! - [`jobs`] tracks bounded in-flight job submissions and early signal completions.
//! - [`units`] handles unit property inspection, revision verification, and
//!   connection helpers.

mod jobs;
#[cfg(test)]
mod pinned_tests;
mod types;
mod units;

#[cfg(test)]
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use tokio::task::JoinHandle;
use zbus::proxy::CacheProperties;
use zbus::zvariant::OwnedObjectPath;

use crate::error::{Error, Result, is_no_such_unit};
use crate::manager_proxy::{ManagerProxy, ServiceProxy, UnitProxy};

pub use types::{JobOutcome, JobResult, ManagerIncarnation, UnitActiveState};

use jobs::*;
use units::*;

const SYSTEMD_ALREADY_SUBSCRIBED: &str = "org.freedesktop.systemd1.AlreadySubscribed";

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
