//! Coupled serving lifecycle for the campaign listener, runtimes, and executor.

use std::io;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::{
    AttachedPackagedQemuExecutor, CampaignLoopbackServer, CampaignLoopbackServerReport,
    CampaignLoopbackServerShutdown, ExecutorLocalServiceReport, UnixPeerCampaignPolicy,
};

use super::authority::CampaignLocalAuthorizer;
use super::error::CampaignLocalServiceError;
use super::maintenance::{self, CampaignStoreMaintenanceOwner};
use super::runtime_registry::{CampaignRuntimeAttachmentHandle, CampaignRuntimeRegistryOwner};

/// Exclusive owner of one durable local CampaignService incarnation.
pub struct CampaignLocalService {
    pub(super) server: CampaignLoopbackServer<UnixPeerCampaignPolicy, CampaignLocalAuthorizer>,
    pub(super) executor: Option<AttachedPackagedQemuExecutor>,
    pub(super) maintenance: Option<CampaignStoreMaintenanceOwner>,
    pub(super) _transfer_journal: crate::DirectoryCampaignTransferJournal,
    // This owner is last so its repository lock outlives runtime and executor
    // cleanup even when the containing service is dropped without `serve`.
    pub(super) runtime_registry: CampaignRuntimeRegistryOwner,
}

/// Final listener and packaged-executor reports from one campaign service incarnation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignLocalServiceReport {
    listener: CampaignLoopbackServerReport,
    executor: Option<ExecutorLocalServiceReport>,
}

impl CampaignLocalServiceReport {
    /// Returns bounded campaign listener and connection counters.
    #[must_use]
    pub const fn listener(self) -> CampaignLoopbackServerReport {
        self.listener
    }

    /// Returns the packaged executor shutdown report when one was attached.
    #[must_use]
    pub const fn executor(self) -> Option<ExecutorLocalServiceReport> {
        self.executor
    }
}

impl CampaignLocalService {
    /// Installs a deployment-owned operational diagnostic sink before serving.
    ///
    /// The sink receives validated request failures and closed connection
    /// failure categories without gaining repository or runtime authority.
    #[must_use]
    pub fn with_diagnostic_sink(
        mut self,
        diagnostic_sink: Arc<dyn crate::CampaignServiceDiagnosticSink>,
    ) -> Self {
        self.server = self.server.with_diagnostic_sink(diagnostic_sink);
        self
    }

    /// Returns a weak capability for bounded post-bind runtime attachment.
    ///
    /// The handle exposes no repository or component-authority access and
    /// becomes permanently closed when this service begins shutdown or is
    /// dropped. An attachment already in progress is allowed to finish or fail
    /// before repository namespace ownership is released.
    #[must_use]
    pub fn runtime_attachment_handle(&self) -> CampaignRuntimeAttachmentHandle {
        self.runtime_registry.handle()
    }

    /// Returns a cloneable sticky shutdown authority.
    #[must_use]
    pub fn shutdown_handle(&self) -> CampaignLoopbackServerShutdown {
        self.server.shutdown_handle()
    }

    /// Serves authenticated campaign requests until sticky shutdown.
    ///
    /// Any attached runtime or packaged-executor termination stops the shared
    /// listener. Listener shutdown then cancels and joins runtimes and waits
    /// for executor cleanup. If semantic workers remain after its bounded wait,
    /// they retain the repository and executor endpoint and return a pending
    /// cleanup error instead of claiming a completed shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignLocalServiceError::Listener`] when listener acceptance
    /// or a worker invariant fails, or the corresponding runtime, executor, or
    /// monitor error when a coupled owner fails. Unfinished executor workers
    /// retain repository and executor endpoint ownership.
    pub fn serve(self) -> Result<CampaignLocalServiceReport, CampaignLocalServiceError> {
        let Self {
            server,
            executor,
            mut maintenance,
            _transfer_journal,
            runtime_registry,
        } = self;
        let executor_monitor = match spawn_executor_monitor(&server, executor.as_ref()) {
            Ok(monitor) => monitor,
            Err(source) => {
                let maintenance_result = shutdown_maintenance(&mut maintenance);
                let runtime_result = runtime_registry.close_and_join();
                let executor_result = shutdown_executor(executor);
                maintenance_result?;
                let _executor_report = executor_result?;
                runtime_result?;
                return Err(CampaignLocalServiceError::PackagedExecutorMonitorSpawn { source });
            }
        };

        let result = server.serve().map_err(CampaignLocalServiceError::Listener);
        let maintenance_result = shutdown_maintenance(&mut maintenance);
        let runtime_result = runtime_registry.close_and_join();
        let executor_result = drain_executor(executor);
        let executor_monitor_result = join_executor_monitor(executor_monitor);

        executor_monitor_result?;
        maintenance_result?;
        let executor = executor_result?;
        runtime_result?;
        result.map(|listener| CampaignLocalServiceReport { listener, executor })
    }
}

fn spawn_executor_monitor(
    server: &CampaignLoopbackServer<UnixPeerCampaignPolicy, CampaignLocalAuthorizer>,
    executor: Option<&AttachedPackagedQemuExecutor>,
) -> Result<Option<JoinHandle<()>>, io::Error> {
    executor
        .map(|executor| {
            let completion = executor.completion_handle();
            let shutdown = server.shutdown_handle();
            thread::Builder::new()
                .name(String::from("crucible-packaged-executor-monitor"))
                .spawn(move || {
                    completion.wait();
                    shutdown.shutdown();
                })
        })
        .transpose()
}

fn shutdown_maintenance(
    maintenance: &mut Option<CampaignStoreMaintenanceOwner>,
) -> Result<(), CampaignLocalServiceError> {
    maintenance
        .as_mut()
        .map(CampaignStoreMaintenanceOwner::close_and_join)
        .transpose()
        .map_err(|error| match error {
            maintenance::MaintenanceJoinError::Operation(failure) => {
                CampaignLocalServiceError::StoreMaintenanceFailed {
                    operation: failure.operation,
                    boundary: failure.boundary,
                    source: failure.source,
                }
            }
            maintenance::MaintenanceJoinError::Panicked => {
                CampaignLocalServiceError::StoreMaintenancePanicked
            }
        })
        .map(|_| ())
}

fn drain_executor(
    executor: Option<AttachedPackagedQemuExecutor>,
) -> Result<Option<ExecutorLocalServiceReport>, CampaignLocalServiceError> {
    executor
        .map(AttachedPackagedQemuExecutor::drain_and_join)
        .transpose()
        .map_err(CampaignLocalServiceError::PackagedExecutorJoin)
}

fn shutdown_executor(
    executor: Option<AttachedPackagedQemuExecutor>,
) -> Result<Option<ExecutorLocalServiceReport>, CampaignLocalServiceError> {
    executor
        .map(AttachedPackagedQemuExecutor::shutdown_and_join)
        .transpose()
        .map_err(CampaignLocalServiceError::PackagedExecutorJoin)
}

fn join_executor_monitor(monitor: Option<JoinHandle<()>>) -> Result<(), CampaignLocalServiceError> {
    if monitor.is_some_and(|monitor| monitor.join().is_err()) {
        Err(CampaignLocalServiceError::PackagedExecutorMonitorPanicked)
    } else {
        Ok(())
    }
}
