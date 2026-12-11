//! Live QEMU plugin installation and process-lifetime runtime ownership.
//!
//! This module joins the existing typed registration stages without weakening
//! their fail-stop boundaries. The active owner is published only after the
//! complete required callback set is registered, `SetupAck(0)` is sent, and the
//! mapped boot barrier releases. Production preflight validates every callback
//! required by the selected launch mode before the control handshake or any
//! QEMU callback registration; optional white-box mode remains closed until its
//! concrete trap and guest-memory callback ABI is available.

pub(crate) mod callback_quiescence;
mod hot_fork;
mod install;
pub(crate) mod live_callbacks;
mod live_whitebox;
mod owned_state;
mod teardown;
mod worker_quiescence;

use hot_fork::*;
#[cfg(test)]
use install::*;
pub(crate) use install::{
    FailClosedOwnedCallbackRegistrar, PluginRuntimeReservation, install_live_runtime,
    reserve_runtime,
};
pub use install::{PluginRuntimeOwner, active_runtime_is_published};
pub(crate) use owned_state::OwnedCallbackRuntimeState;
pub use owned_state::{OwnedCallbackRegistrationMask, RequiredOwnedCallbacksRegistered};
use teardown::*;
pub(crate) use teardown::{LiveInstallCapabilities, OwnedCallbackRegistrar};

use callback_quiescence::LiveCallbackQuiescence;
use worker_quiescence::{
    LiveWorkerQuiescence, WORKER_FINGERPRINT, WORKER_REQUIRED, WORKER_RUN_CONTROL, WORKER_TEARDOWN,
    WorkerForkChildResetError, WorkerQuiescenceSnapshot,
};

#[cfg(test)]
use live_callbacks::clear_live_vcpu_time_state_for_test;
pub use live_callbacks::{LiveDeviceCallbackError, LiveVcpuTimeCallbackError};
use live_callbacks::{LiveVcpuTimeCallbackCapabilities, LiveVcpuTimeCallbackRegistrar};

#[cfg(unix)]
use std::io::{self, Read as _, Write as _};
use std::marker::PhantomPinned;
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use thiserror::Error;

#[cfg(unix)]
use crucible_qemu_protocol::ControlLifecycleStream;
#[cfg(unix)]
use crucible_qemu_shmem::{NodeSlot, RegionHeader};

use crate::coverage::{LiveBasicBlockCoverage, LiveCoverageShmemProducer};
#[cfg(unix)]
use crate::setup::signal_teardown_wake_fd;
use crate::{
    BootBarrierRelease, CoverageCapabilities, CoverageError, PluginArgs, PluginRegistrationReady,
    PluginRegistrationSequence, PluginRegistrationSequenceError, PluginRegistrationStep,
    PluginSetupCompletion, PluginSetupError, PluginTimeControlOwnership, QemuAdvanceTimeTicksFn,
    QemuBasicBlockCoverageApis, QemuClockDeadlineFn, QemuPluginId, QemuRegisterWakeFdFn,
    QemuRequestShutdownFn, QemuRequestTimeControlFn, send_callback_registration_failure_ack,
};
use crate::{PluginHostQuit, PluginShutdownRequested};
#[cfg(unix)]
use crate::{PluginQemuShutdownError, PluginTeardown};

/// One production teardown proof delivered to the sole teardown worker.
pub(super) enum LiveRuntimeTeardownTrigger {
    /// The lifecycle reader consumed host `Quit` during RUN.
    HostQuit(PluginHostQuit),
    /// A live callback acquire-observed the shared shutdown flag.
    SharedShutdown(PluginShutdownRequested),
    /// RUN control was malformed, unsolicited, closed, or otherwise unreadable.
    RunControlFault { diagnostic: String },
}

/// Replaceable route from callback state to the current process's teardown worker.
///
/// A hot-fork child retains callback allocations at their original addresses,
/// but it does not retain the parent's worker threads. The barrier guarantees
/// that no callback or lifecycle worker is using this lock across `fork(2)`;
/// child initialization can therefore replace the disconnected sender before
/// callback admission reopens.
pub(super) struct LiveRuntimeTeardownRouter {
    sender: Mutex<mpsc::Sender<LiveRuntimeTeardownTrigger>>,
}

impl LiveRuntimeTeardownRouter {
    fn new(sender: mpsc::Sender<LiveRuntimeTeardownTrigger>) -> Arc<Self> {
        Arc::new(Self {
            sender: Mutex::new(sender),
        })
    }

    fn send(&self, trigger: LiveRuntimeTeardownTrigger) -> Result<(), ()> {
        self.sender
            .lock()
            .map_err(|_poisoned| ())?
            .send(trigger)
            .map_err(|_disconnected| ())
    }

    pub(super) fn replace(
        &self,
        sender: mpsc::Sender<LiveRuntimeTeardownTrigger>,
    ) -> Result<(), ()> {
        let mut current = self.sender.lock().map_err(|_poisoned| ())?;
        *current = sender;
        Ok(())
    }
}

/// Callback families that must be live before the plugin can acknowledge setup.
pub const REQUIRED_OWNED_CALLBACK_FAMILIES: &str = "vCPU init/resume/idle, network TX/RX, block submit/poll, 9p burst/submit/poll, and optional white-box doorbell";

const RUNTIME_VACANT: u8 = 0;
const RUNTIME_INSTALLING: u8 = 1;
const RUNTIME_ACTIVE: u8 = 2;
const RUNTIME_FAILED: u8 = 3;
const CHILD_RUNTIME_TEMPLATE: u8 = 0;
const CHILD_RUNTIME_INITIALIZING: u8 = 1;
const CHILD_RUNTIME_WORKERS_HELD: u8 = 2;
const CHILD_RUNTIME_ACTIVE: u8 = 3;
const CHILD_RUNTIME_FAILED: u8 = 4;
static RUNTIME_STATE: AtomicU8 = AtomicU8::new(RUNTIME_VACANT);
#[cfg(test)]
static RUNTIME_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(test)]
static LIVE_COVERAGE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
extern "C" fn test_hot_fork_child_request_shutdown(_failure: i32) {}

#[cfg(test)]
pub(crate) struct RuntimeStateTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for RuntimeStateTestGuard {
    fn drop(&mut self) {
        clear_live_vcpu_time_state_for_test();
        RUNTIME_STATE.store(RUNTIME_VACANT, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn isolate_runtime_state_for_test() -> RuntimeStateTestGuard {
    let lock = match RUNTIME_TEST_LOCK.lock() {
        Ok(lock) => lock,
        Err(poisoned) => poisoned.into_inner(),
    };
    RUNTIME_STATE.store(RUNTIME_VACANT, Ordering::Release);
    RuntimeStateTestGuard { _lock: lock }
}

#[cfg(test)]
pub(crate) fn isolate_coverage_callback_model_for_test() -> std::sync::MutexGuard<'static, ()> {
    match LIVE_COVERAGE_TEST_LOCK.lock() {
        Ok(lock) => lock,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Formats a deterministic install diagnostic without host-clock input.
#[must_use]
pub(crate) fn install_failure_diagnostic(error: &PluginLiveBoundaryError) -> String {
    format!("crucible-qemu-plugin: install failed: {error}")
}

/// Writes a deterministic install failure to standard error.
pub(crate) fn emit_install_failure_diagnostic(error: &PluginLiveBoundaryError) {
    let diagnostic = install_failure_diagnostic(error);
    let _write_result = writeln!(std::io::stderr().lock(), "{diagnostic}");
}

/// An error produced while registering plugin-owned callbacks.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum OwnedCallbackRegistrationError {
    /// One or more required live callback adapters do not exist yet.
    #[error("required callback adapters are unavailable: {families}")]
    AdaptersUnavailable {
        /// Callback families that still need live QEMU-facing adapters.
        families: &'static str,
    },
    /// The live vCPU-boundary, sim-time, or network callback slice failed.
    #[error("live production callback registration failed: {source}")]
    LiveVcpuTime {
        /// Underlying capability, mapping, or dispatch-state failure.
        source: LiveVcpuTimeCallbackError,
    },
    /// The registrar did not prove every callback required by the selected mode.
    #[error(
        "owned callback registration mask is incomplete: required {required:#06x}, got {actual:#06x}"
    )]
    IncompleteRegistrationMask {
        /// Exact mask required by the launch arguments.
        required: u16,
        /// Mask actually installed by the registrar.
        actual: u16,
    },
}

/// A failure crossing from QEMU's raw install boundary into live registration.
#[derive(Debug, Error)]
pub(crate) enum PluginLiveBoundaryError {
    /// Raw ABI validation or deterministic capability resolution failed.
    #[error("QEMU plugin ABI validation failed: {0}")]
    Abi(#[from] crate::QemuPluginAbiError),
    /// The ordered live registration sequence failed.
    #[error("QEMU plugin live registration failed: {0}")]
    Runtime(#[from] PluginRuntimeInstallError),
}

/// An error produced while building or publishing the live plugin runtime.
#[derive(Debug, Error)]
pub enum PluginRuntimeInstallError {
    /// The inherited control descriptor could not be duplicated safely.
    #[error("duplicating plugin control fd {fd} failed: {source}")]
    DuplicateControlFd {
        /// Rejected inherited descriptor.
        fd: i32,
        /// Underlying descriptor error.
        source: std::io::Error,
    },
    /// The lifecycle-aware control stream could not be advanced safely.
    #[error("plugin control lifecycle failed: {source}")]
    ControlLifecycle {
        /// Underlying control lifecycle or frame I/O error.
        source: crucible_qemu_protocol::ControlLifecycleIoError,
    },
    /// The teardown worker could not bind its stable mapped node slot.
    #[error("binding plugin teardown slot failed: {source}")]
    TeardownSlot {
        /// Underlying mapped-region access error.
        source: crucible_qemu_shmem::MappedSetupRegionAccessError,
    },
    /// The lifecycle control worker thread could not be started.
    #[error("spawning plugin run-control worker failed: {source}")]
    ControlWorkerSpawn {
        /// Underlying host thread-creation error.
        source: std::io::Error,
    },
    /// The sole teardown worker thread could not be started.
    #[error("spawning plugin teardown worker failed: {source}")]
    TeardownWorkerSpawn {
        /// Underlying host thread-creation error.
        source: std::io::Error,
    },
    /// A typed registration step failed.
    #[error("live plugin registration failed: {source}")]
    Registration {
        /// Underlying fail-stop sequence error.
        source: PluginRegistrationSequenceError,
    },
    /// The complete required callback set was unavailable.
    #[error("live plugin callback registration failed at RegisterCallbacks: {source}")]
    OwnedCallbacks {
        /// Underlying callback registration error.
        source: OwnedCallbackRegistrationError,
    },
    /// Callback registration state was accessed after ownership was promoted.
    #[error("callback registration state was already promoted")]
    CallbackRegistrationAlreadyPromoted,
    /// Registered callback ownership was required before it was proven.
    #[error("callback registration proof is not available")]
    CallbackRegistrationProofUnavailable,
    /// Setup-time QEMU fault capability admission failed before guest start.
    #[error("live QEMU fault capability admission failed: {source}")]
    FaultCapabilityAdmission {
        /// Exact bridge or QEMU capability failure.
        source: LiveVcpuTimeCallbackError,
    },
    /// The fixed plugin resource manifest could not be represented.
    #[error("plugin resource manifest shape is not representable")]
    ResourceManifestShape,
    /// QEMU rejected the fixed plugin resource manifest.
    #[error("QEMU rejected the plugin resource manifest with status {status}")]
    ResourceManifestRejected {
        /// Negative errno-style status returned by patched QEMU.
        status: i32,
    },
    /// QEMU rejected the process-lifetime callback-barrier registration.
    #[error("QEMU rejected the hot-fork callback barrier with status {status}")]
    HotForkBarrierRejected {
        /// Negative errno-style QEMU status.
        status: i32,
    },
    /// QEMU rejected fork-child runtime reconstruction registration.
    #[error("QEMU rejected the hot-fork child runtime with status {status}")]
    HotForkChildRuntimeRejected {
        /// Negative errno-style QEMU status.
        status: i32,
    },
    /// The callback failure could not be acknowledged to the host.
    #[error(
        "callback registration failed at RegisterCallbacks ({callback_source}); acknowledging that failure also failed: {ack_source}"
    )]
    CallbackFailureAck {
        /// Original callback registration failure.
        callback_source: Box<OwnedCallbackRegistrationError>,
        /// Underlying setup acknowledgement failure.
        ack_source: PluginSetupError,
    },
    /// Callback registration panicked after pinned userdata became observable.
    #[error("live plugin callback registration panicked at RegisterCallbacks")]
    CallbackRegistrationPanicked,
    /// Callback registration panicked and its failure acknowledgement also failed.
    #[error(
        "live plugin callback registration panicked; acknowledging that failure also failed: {ack_source}"
    )]
    CallbackPanicFailureAck {
        /// Underlying setup acknowledgement failure.
        ack_source: PluginSetupError,
    },
    /// A non-panic failure after callback registration could not be acknowledged.
    #[error(
        "post-registration failure ({failure}); acknowledging that failure also failed: {ack_source}"
    )]
    PostRegistrationFailureAck {
        /// Original post-registration failure diagnostic.
        failure: String,
        /// Underlying setup acknowledgement failure.
        ack_source: PluginSetupError,
    },
    /// Installation panicked after callback registration had begun.
    #[error("live plugin installation panicked after callback registration at {stage}")]
    PostRegistrationPanicked {
        /// Registration stage active when the panic was caught.
        stage: &'static str,
    },
    /// A post-registration panic and its failure acknowledgement both failed.
    #[error(
        "live plugin installation panicked after callback registration at {stage}; acknowledging that failure also failed: {ack_source}"
    )]
    PostRegistrationPanicFailureAck {
        /// Registration stage active when the panic was caught.
        stage: &'static str,
        /// Underlying setup acknowledgement failure.
        ack_source: PluginSetupError,
    },
    /// Another install owns, published, or irreversibly failed the singleton slot.
    #[error("the plugin runtime singleton is unavailable: installing, active, or failed")]
    RuntimeAlreadyReserved,
}

#[cfg(all(test, unix))]
mod tests;
