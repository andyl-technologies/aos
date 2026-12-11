//! Block-I/O servicing diagnostics counters and error types.

use super::*;

/// A shared diagnostic sink for one live block-I/O servicing run.
///
/// The block-servicing poll loop lives inside the [`crate::QemuLiveHostIoRuntime`]
/// that is moved into the node, so a run cannot read the servicer back out
/// afterward. Instead the runtime writes each observation here and the runner
/// holds a clone (via [`BlockIoDiagnostics::shared`]), reading the accumulated
/// evidence once the advance returns. All fields are updated from the single
/// advance-driving thread; the atomics exist only so the sink is `Sync` enough to
/// live behind the node's boxed runtime.
#[derive(Debug, Default)]
pub struct BlockIoDiagnostics {
    frames_processed: AtomicUsize,
    write_frames_processed: AtomicUsize,
    frames_delivered: AtomicUsize,
    service_calls: AtomicUsize,
    first_request_seen: AtomicBool,
    first_request_icount: AtomicU64,
    first_completion_horizon: AtomicU64,
    last_current_icount: AtomicU64,
    max_current_icount: AtomicU64,
    last_device_io_active: AtomicBool,
    last_idle_wake_icount: AtomicU64,
    last_control_boundary_ack: AtomicU32,
    active_control_boundary_ack_seen: AtomicBool,
    last_active_control_boundary_ack: AtomicU32,
}

impl BlockIoDiagnostics {
    /// Creates an empty diagnostic sink wrapped for sharing across the boundary.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Records one servicing observation from the runtime poll loop.
    ///
    /// `current_icount`, `device_io_active`, and `idle_wake_icount` are the guest
    /// slot's published state at the poll; `serviced` is the servicing outcome.
    pub(crate) fn record(
        &self,
        current_icount: u64,
        device_io_active: bool,
        idle_wake_icount: u64,
        control_boundary_ack: u32,
        serviced: &QemuLiveBlockIoServiceStep,
    ) {
        self.service_calls.fetch_add(1, Ordering::Relaxed);
        if serviced.processed > 0 {
            self.frames_processed
                .fetch_add(serviced.processed, Ordering::Relaxed);
            if !self.first_request_seen.swap(true, Ordering::Relaxed) {
                self.first_request_icount.store(
                    serviced.first_request_icount.unwrap_or(current_icount),
                    Ordering::Relaxed,
                );
                self.first_completion_horizon.store(
                    serviced.computed_completion_icount.unwrap_or(0),
                    Ordering::Relaxed,
                );
            }
        }
        if serviced.write_frames_processed > 0 {
            self.write_frames_processed
                .fetch_add(serviced.write_frames_processed, Ordering::Relaxed);
        }
        if serviced.delivered > 0 {
            self.frames_delivered
                .fetch_add(serviced.delivered, Ordering::Relaxed);
        }
        self.observe_slot(
            current_icount,
            device_io_active,
            idle_wake_icount,
            control_boundary_ack,
        );
    }

    /// Records the latest guest-slot state independently of a servicing call.
    ///
    /// A response delivery can be the final operation the host servicer needs
    /// to perform. The guest clears `device_io_active` only after consuming
    /// that response, so sampling slot state solely when servicing would retain
    /// the pre-consumption value forever. The drive loop calls this on every
    /// poll so terminal progress evidence describes the guest after delivery,
    /// without adding no-op device service calls.
    pub(crate) fn observe_slot(
        &self,
        current_icount: u64,
        device_io_active: bool,
        idle_wake_icount: u64,
        control_boundary_ack: u32,
    ) {
        self.last_current_icount
            .store(current_icount, Ordering::Relaxed);
        self.max_current_icount
            .fetch_max(current_icount, Ordering::Relaxed);
        self.last_device_io_active
            .store(device_io_active, Ordering::Relaxed);
        self.last_idle_wake_icount
            .store(idle_wake_icount, Ordering::Relaxed);
        self.last_control_boundary_ack
            .store(control_boundary_ack, Ordering::Relaxed);
        if device_io_active && control_boundary_ack & 1 == 0 {
            self.active_control_boundary_ack_seen
                .store(true, Ordering::Relaxed);
            self.last_active_control_boundary_ack
                .store(control_boundary_ack, Ordering::Relaxed);
        }
    }

    /// Returns a plain-value snapshot of the accumulated observations.
    #[must_use]
    pub fn snapshot(&self) -> BlockIoDiagnosticsSnapshot {
        let saw_request = self.first_request_seen.load(Ordering::Relaxed);
        BlockIoDiagnosticsSnapshot {
            frames_processed: self.frames_processed.load(Ordering::Relaxed),
            write_frames_processed: self.write_frames_processed.load(Ordering::Relaxed),
            frames_delivered: self.frames_delivered.load(Ordering::Relaxed),
            service_calls: self.service_calls.load(Ordering::Relaxed),
            first_request_icount: saw_request
                .then(|| self.first_request_icount.load(Ordering::Relaxed)),
            first_completion_horizon: saw_request.then_some(()).and_then(|()| {
                let horizon = self.first_completion_horizon.load(Ordering::Relaxed);
                (horizon != 0).then_some(horizon)
            }),
            last_current_icount: self.last_current_icount.load(Ordering::Relaxed),
            max_current_icount: self.max_current_icount.load(Ordering::Relaxed),
            last_device_io_active: self.last_device_io_active.load(Ordering::Relaxed),
            last_idle_wake_icount: self.last_idle_wake_icount.load(Ordering::Relaxed),
            last_control_boundary_ack: self.last_control_boundary_ack.load(Ordering::Relaxed),
            last_active_control_boundary_ack: self
                .active_control_boundary_ack_seen
                .load(Ordering::Relaxed)
                .then(|| {
                    self.last_active_control_boundary_ack
                        .load(Ordering::Relaxed)
                }),
        }
    }
}

/// A plain-value snapshot of the [`BlockIoDiagnostics`] accumulated for a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockIoDiagnosticsSnapshot {
    /// Total request frames drained and COMPUTEd across the run.
    pub frames_processed: usize,
    /// Total write request frames drained and COMPUTEd across the run.
    pub write_frames_processed: usize,
    /// Total response frames published to the response ring across the run.
    pub frames_delivered: usize,
    /// Number of poll-loop servicing calls made across the run.
    pub service_calls: usize,
    /// Guest icount observed when the first request frame was processed.
    pub first_request_icount: Option<u64>,
    /// Device completion horizon computed for the first processed request.
    pub first_completion_horizon: Option<u64>,
    /// Guest icount observed at the final poll.
    pub last_current_icount: u64,
    /// Highest guest icount observed across the run.
    pub max_current_icount: u64,
    /// Whether the guest slot last advertised active device I/O.
    pub last_device_io_active: bool,
    /// The guest slot's last published idle-wake icount.
    pub last_idle_wake_icount: u64,
    /// The guest slot's final release-acknowledged host control token.
    pub last_control_boundary_ack: u32,
    /// Most recent even host token observed while guest device I/O was active.
    pub last_active_control_boundary_ack: Option<u32>,
}

/// Error returned by the live block-I/O servicer.
#[derive(Debug, Error)]
pub enum QemuLiveBlockIoServicerError {
    /// The bounded host-work owner could not be created or reached.
    #[error("block host worker failed: {message}")]
    HostWorker {
        /// Stable worker diagnostic.
        message: String,
    },
    /// Another thread panicked while mutating the authoritative block device.
    #[error("authoritative block-device lock is poisoned")]
    DeviceLockPoisoned,
    /// Another thread panicked while publishing a remote device mutation.
    #[error("block-device notification lock is poisoned")]
    NotificationLockPoisoned,
    /// A runtime wake was attached to the same authoritative device twice.
    #[error("block-device remote-mutation wake channel is already attached")]
    NotificationWakeAlreadyAttached,
    /// A remotely addressable device was exposed before its runtime wake was attached.
    #[error("block-device remote-mutation wake channel is not attached")]
    NotificationWakeMissing,
    /// The destination runtime could not be awakened after a remote mutation.
    #[error("wake destination block runtime after remote mutation failed: {source}")]
    NotificationWake {
        /// Underlying eventfd write error.
        source: std::io::Error,
    },
    /// A cross-device operation named one device twice or aliased its handles.
    #[error("cross-device block transaction does not identify two distinct devices")]
    CrossDeviceIdentityMismatch,
    /// Pre-ready block discovery carried a malformed request frame.
    #[error("pre-ready block discovery carried a malformed request")]
    MalformedInitializationRequest,
    /// Pre-ready staged storage work exceeded its deterministic settle bound.
    #[error("pre-ready block discovery did not settle within the hard step bound")]
    InitializationDidNotSettle,
    /// Per-pass diagnostic accounting exceeded the host integer width.
    #[error("block-I/O service accounting overflowed")]
    ServiceAccountingOverflow,
    /// The adapter request sequence no longer fits its stable wire width.
    #[error("block-I/O request sequence exhausted")]
    RequestSequenceOverflow,
    /// The checkpoint belongs to a different QEMU execution checkpoint.
    #[error("block-I/O checkpoint does not match the QEMU execution binding")]
    CheckpointBindingMismatch,
    /// The restore region's ABI geometry differs from the captured region.
    #[error("block-I/O checkpoint does not match the shared-memory region layout")]
    CheckpointRegionMismatch,
    /// The shared-memory region could not be mapped read-write.
    #[error("map block-I/O shared-memory region failed: {source}")]
    MapRegion {
        /// Underlying mapping error.
        source: SetupRegionMapError,
    },
    /// The mapped `SLOT_BLK_IO` rings could not be borrowed.
    #[error("access SLOT_BLK_IO rings failed: {source}")]
    RegionAccess {
        /// Underlying mapped-region access error.
        source: MappedSetupRegionAccessError,
    },
    /// The block device rejected a servicing operation.
    #[error("block device servicing failed: {source}")]
    Device {
        /// Underlying device error.
        source: DeviceError,
    },
    /// A checkpoint was attempted without a plugin-acknowledged coordinated pause.
    #[error("block-I/O checkpoint requires a plugin-acknowledged coordinated pause")]
    CheckpointNotQuiescent,
    /// Restore would overwrite live frames in the new shared-memory region.
    #[error(
        "block-I/O restore region is not empty (requests={request_depth}, responses={response_depth})"
    )]
    RestoreRegionNotEmpty {
        /// Live guest-to-device frames.
        request_depth: u64,
        /// Live device-to-guest frames.
        response_depth: u64,
    },
}
