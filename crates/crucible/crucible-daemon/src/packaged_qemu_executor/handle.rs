//! Prepared and running lifecycle handles for the packaged local QEMU executor.
//!
//! This module owns [`PackagedQemuExecutor`], the background thread wrapper
//! [`AttachedPackagedQemuExecutor`], completion signaling, and shutdown/join
//! error aggregation across the listener, exact-pin materializer, and retained
//! hot-fork source owner.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use crucible_campaign::{
    CampaignOperationalStatusProvider, CampaignRepository, ScenarioArtifactId,
};

use crate::{
    DirectoryAssignmentLedger, ExecutorLocalService, ExecutorLocalServiceError,
    ExecutorLocalServiceReport, ExecutorLocalServiceShutdown,
};

use super::admission::PackagedAttemptAdmission;
use super::exact_pin_materializer::{
    PackagedExactPinMaterializerError, PackagedExactPinMaterializerOwner,
};
use super::hot_fork::{PackagedQemuHotForkSourceOwner, PackagedQemuHotForkSourceShutdownError};

/// Prepared packaged executor pool bound to one exact campaign repository.
pub struct PackagedQemuExecutor {
    pub(super) repository_identity: Arc<CampaignRepository>,
    pub(super) admitted_scenarios: BTreeSet<ScenarioArtifactId>,
    pub(super) endpoint: PathBuf,
    pub(super) service: ExecutorLocalService<DirectoryAssignmentLedger, PackagedAttemptAdmission>,
    pub(super) exact_pin_materializer: PackagedExactPinMaterializerOwner,
    pub(super) operational_status: Arc<dyn CampaignOperationalStatusProvider>,
    pub(super) hot_fork_owner: Option<Box<dyn PackagedQemuHotForkSourceOwner>>,
    pub(super) hot_fork_retention: Option<Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>>,
    pub(super) campaign_debug: Arc<crate::CampaignDebugQemuCapability>,
}

impl PackagedQemuExecutor {
    /// Returns the durable hot-fallback root catalog for campaign GC.
    #[must_use]
    pub fn hot_fork_retention_admin(
        &self,
    ) -> Option<Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>> {
        self.hot_fork_retention.as_ref().map(Arc::clone)
    }
}

/// Running packaged executor-pool thread coupled to one daemon service lifecycle.
pub struct AttachedPackagedQemuExecutor {
    repository_identity: Arc<CampaignRepository>,
    admitted_scenarios: BTreeSet<ScenarioArtifactId>,
    endpoint: PathBuf,
    operational_status: Arc<dyn CampaignOperationalStatusProvider>,
    hot_fork_retention: Option<Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>>,
    campaign_debug: Arc<crate::CampaignDebugQemuCapability>,
    shutdown: ExecutorLocalServiceShutdown<DirectoryAssignmentLedger, PackagedAttemptAdmission>,
    completion: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<Result<ExecutorLocalServiceReport, PackagedQemuExecutorJoinError>>>,
}

impl AttachedPackagedQemuExecutor {
    /// Starts the fixed listener/worker owner on one named daemon thread.
    ///
    /// # Errors
    ///
    /// Returns [`PackagedQemuExecutorStartError`] when the operating system
    /// cannot create the single service-owner thread.
    pub fn start(service: PackagedQemuExecutor) -> Result<Self, PackagedQemuExecutorStartError> {
        let PackagedQemuExecutor {
            repository_identity,
            admitted_scenarios,
            endpoint,
            service,
            exact_pin_materializer,
            operational_status,
            hot_fork_owner,
            hot_fork_retention,
            campaign_debug,
        } = service;
        let shutdown = service.shutdown_handle();
        let completion = Arc::new((Mutex::new(false), Condvar::new()));
        let thread_completion = Arc::clone(&completion);
        let thread = thread::Builder::new()
            .name(String::from("crucible-packaged-qemu-executor"))
            .spawn(move || {
                let _completion = PackagedQemuExecutorCompletionGuard(thread_completion);
                let service_result = service
                    .with_drain_policy(crate::ExecutorDrainPolicy::default())
                    .serve();
                exact_pin_materializer.request_shutdown();
                let materializer_result = exact_pin_materializer.join();
                let hot_fork_result = hot_fork_owner
                    .as_ref()
                    .map(|owner| {
                        owner.demote_published_boundaries()?;
                        owner.orderly_shutdown()
                    })
                    .unwrap_or(Ok(()));
                combine_packaged_qemu_join_results(
                    service_result,
                    materializer_result,
                    hot_fork_result,
                )
            })
            .map_err(|source| PackagedQemuExecutorStartError::Spawn { source })?;
        Ok(Self {
            repository_identity,
            admitted_scenarios,
            endpoint,
            operational_status,
            hot_fork_retention,
            campaign_debug,
            shutdown,
            completion,
            thread: Some(thread),
        })
    }

    /// Returns a cloneable completion signal for daemon lifecycle coupling.
    #[must_use]
    pub fn completion_handle(&self) -> PackagedQemuExecutorCompletion {
        PackagedQemuExecutorCompletion {
            state: Arc::clone(&self.completion),
        }
    }

    pub(crate) fn uses_repository(&self, repository: &Arc<CampaignRepository>) -> bool {
        Arc::ptr_eq(&self.repository_identity, repository)
    }

    /// Returns every exact scenario artifact backed by the native catalog.
    pub(crate) const fn admitted_scenarios(&self) -> &BTreeSet<ScenarioArtifactId> {
        &self.admitted_scenarios
    }

    /// Returns the exact managed endpoint served by this pool.
    pub(crate) fn endpoint(&self) -> &Path {
        &self.endpoint
    }

    /// Returns generation-bound operational status for the packaged pool.
    pub(crate) fn operational_status_provider(&self) -> Arc<dyn CampaignOperationalStatusProvider> {
        Arc::clone(&self.operational_status)
    }

    /// Returns owner-only exact-restore authority for campaign debug sessions.
    #[must_use]
    pub fn campaign_debug_capability(&self) -> Arc<crate::CampaignDebugQemuCapability> {
        Arc::clone(&self.campaign_debug)
    }

    /// Returns the durable hot-fallback root catalog for campaign GC.
    #[must_use]
    pub fn hot_fork_retention_admin(
        &self,
    ) -> Option<Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>> {
        self.hot_fork_retention.as_ref().map(Arc::clone)
    }

    /// Requests sticky listener and semantic-worker shutdown.
    pub fn request_shutdown(&self) {
        self.shutdown.shutdown();
    }

    /// Installs or clears an operational wake hook invoked after attempt completion.
    pub(crate) fn set_attempt_completion_wake(&self, wake: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.shutdown.set_attempt_completion_wake(wake);
    }

    /// Requests graceful draining of active runs to `Paused(Raw)` before shutdown.
    ///
    /// New submissions and resumes are rejected immediately with `Draining`,
    /// while active in-flight QEMU attempts checkpoint cleanly to `Paused(Raw)`
    /// before workers exit and retained hot-fork sources demote.
    pub fn request_drain(&self) {
        if self.shutdown.begin_drain().is_err() {
            self.shutdown.shutdown();
        }
    }

    /// Gracefully drains active runs to `Paused(Raw)`, demotes hot-fork sources,
    /// and joins the complete packaged executor owner.
    ///
    /// # Errors
    ///
    /// Returns [`PackagedQemuExecutorJoinError`] when the service reports a
    /// listener/worker failure, hot-fork demotion fails, or its owner thread
    /// escapes through a panic.
    pub fn drain_and_join(
        mut self,
    ) -> Result<ExecutorLocalServiceReport, PackagedQemuExecutorJoinError> {
        self.request_drain();
        self.join_inner()
    }

    /// Requests shutdown and joins the complete packaged executor owner.
    ///
    /// # Errors
    ///
    /// Returns [`PackagedQemuExecutorJoinError`] when the service reports a
    /// listener/worker failure or its owner thread escapes through a panic.
    pub fn shutdown_and_join(
        mut self,
    ) -> Result<ExecutorLocalServiceReport, PackagedQemuExecutorJoinError> {
        self.request_shutdown();
        self.join_inner()
    }

    fn join_inner(&mut self) -> Result<ExecutorLocalServiceReport, PackagedQemuExecutorJoinError> {
        let Some(thread) = self.thread.take() else {
            return Err(PackagedQemuExecutorJoinError::OwnerUnavailable);
        };
        thread
            .join()
            .map_err(|_| PackagedQemuExecutorJoinError::ThreadPanicked)?
    }
}

impl Drop for AttachedPackagedQemuExecutor {
    fn drop(&mut self) {
        self.request_shutdown();
        let _ = self.join_inner();
    }
}

/// Cloneable completion signal for one packaged executor incarnation.
#[derive(Clone)]
pub struct PackagedQemuExecutorCompletion {
    pub(super) state: Arc<(Mutex<bool>, Condvar)>,
}

pub(super) struct PackagedQemuExecutorCompletionGuard(pub(super) Arc<(Mutex<bool>, Condvar)>);

impl Drop for PackagedQemuExecutorCompletionGuard {
    fn drop(&mut self) {
        let (done, changed) = self.0.as_ref();
        match done.lock() {
            Ok(mut done) => {
                *done = true;
                changed.notify_all();
            }
            Err(poisoned) => {
                *poisoned.into_inner() = true;
                changed.notify_all();
            }
        }
    }
}

impl PackagedQemuExecutorCompletion {
    /// Blocks until the packaged executor owner has returned.
    pub fn wait(&self) {
        let (done, changed) = self.state.as_ref();
        let mut done = match done.lock() {
            Ok(done) => done,
            Err(poisoned) => poisoned.into_inner(),
        };
        while !*done {
            done = match changed.wait(done) {
                Ok(done) => done,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
    }
}

/// Failure to start the packaged executor owner thread.
#[derive(Debug, thiserror::Error)]
pub enum PackagedQemuExecutorStartError {
    /// The operating system rejected the fixed service-owner thread.
    #[error("packaged QEMU executor owner thread could not be created")]
    Spawn {
        /// Underlying operating-system failure.
        #[source]
        source: std::io::Error,
    },
}

/// Terminal failure from one attached packaged executor.
#[derive(Debug, thiserror::Error)]
pub enum PackagedQemuExecutorJoinError {
    /// The owner was already joined.
    #[error("packaged QEMU executor owner is unavailable")]
    OwnerUnavailable,
    /// The owner thread escaped through an invariant panic.
    #[error("packaged QEMU executor owner thread panicked")]
    ThreadPanicked,
    /// The listener or semantic pool returned a terminal failure.
    #[error(transparent)]
    Service(#[from] ExecutorLocalServiceError),
    /// Exact-pin materialization failed and stopped the executor.
    #[error(transparent)]
    ExactPinMaterializer(Box<PackagedExactPinMaterializerError>),
    /// Retained source-world shutdown failed after workers stopped.
    #[error(transparent)]
    HotForkSources(Box<PackagedQemuHotForkSourceShutdownError>),
    /// More than one independently owned executor component failed to stop.
    #[error(transparent)]
    Multiple(Box<PackagedQemuExecutorJoinFailures>),
}

/// Complete report when multiple packaged executor owners fail during shutdown.
#[derive(Debug, thiserror::Error)]
#[error("multiple packaged QEMU executor owners failed during shutdown")]
pub struct PackagedQemuExecutorJoinFailures {
    service: Option<Box<ExecutorLocalServiceError>>,
    exact_pin_materializer: Option<Box<PackagedExactPinMaterializerError>>,
    hot_fork_sources: Option<Box<PackagedQemuHotForkSourceShutdownError>>,
}

impl PackagedQemuExecutorJoinFailures {
    /// Returns the listener or semantic-pool failure, when present.
    #[must_use]
    pub fn service(&self) -> Option<&ExecutorLocalServiceError> {
        self.service.as_deref()
    }

    /// Returns the exact-pin materializer failure, when present.
    #[must_use]
    pub fn exact_pin_materializer(&self) -> Option<&PackagedExactPinMaterializerError> {
        self.exact_pin_materializer.as_deref()
    }

    /// Returns the retained source-world shutdown report, when present.
    #[must_use]
    pub fn hot_fork_sources(&self) -> Option<&PackagedQemuHotForkSourceShutdownError> {
        self.hot_fork_sources.as_deref()
    }
}

pub(super) fn combine_packaged_qemu_join_results(
    service: Result<ExecutorLocalServiceReport, ExecutorLocalServiceError>,
    materializer: Result<(), PackagedExactPinMaterializerError>,
    hot_fork: Result<(), PackagedQemuHotForkSourceShutdownError>,
) -> Result<ExecutorLocalServiceReport, PackagedQemuExecutorJoinError> {
    match (service, materializer, hot_fork) {
        (Ok(report), Ok(()), Ok(())) => Ok(report),
        (Err(source), Ok(()), Ok(())) => Err(PackagedQemuExecutorJoinError::Service(source)),
        (Ok(_report), Err(source), Ok(())) => Err(
            PackagedQemuExecutorJoinError::ExactPinMaterializer(Box::new(source)),
        ),
        (Ok(_report), Ok(()), Err(source)) => Err(PackagedQemuExecutorJoinError::HotForkSources(
            Box::new(source),
        )),
        (service, materializer, hot_fork) => Err(PackagedQemuExecutorJoinError::Multiple(
            Box::new(PackagedQemuExecutorJoinFailures {
                service: service.err().map(Box::new),
                exact_pin_materializer: materializer.err().map(Box::new),
                hot_fork_sources: hot_fork.err().map(Box::new),
            }),
        )),
    }
}
