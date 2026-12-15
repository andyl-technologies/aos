//! Live plugin runtime reservation, registration orchestration, and post-registration fault handling.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum PostRegistrationStage {
    RegisterCallbacks,
    RequireCallbackCapabilities,
    RegisterWakeFd,
    AdmitFaultCapabilities,
    RegisterHotForkBarrier,
    RegisterHotForkChildRuntime,
    SealResourceManifest,
    SendReadyAck,
    WaitBootBarrier,
    Finalize,
}

#[cfg(test)]
pub(super) static TEST_POST_REGISTRATION_PANIC_STAGE: AtomicU8 = AtomicU8::new(u8::MAX);

#[cfg(test)]
pub(super) fn maybe_inject_post_registration_panic(stage: PostRegistrationStage) {
    if TEST_POST_REGISTRATION_PANIC_STAGE.load(Ordering::Relaxed) == stage as u8 {
        panic!(
            "injected panic at post-registration stage {}",
            stage.diagnostic()
        );
    }
}

#[cfg(not(test))]
pub(super) const fn maybe_inject_post_registration_panic(_stage: PostRegistrationStage) {}

impl PostRegistrationStage {
    pub(super) const fn diagnostic(self) -> &'static str {
        match self {
            Self::RegisterCallbacks => "RegisterCallbacks",
            Self::RequireCallbackCapabilities => "RequireCallbackCapabilities",
            Self::RegisterWakeFd => "RegisterWakeFd",
            Self::AdmitFaultCapabilities => "AdmitFaultCapabilities",
            Self::RegisterHotForkBarrier => "RegisterHotForkBarrier",
            Self::RegisterHotForkChildRuntime => "RegisterHotForkChildRuntime",
            Self::SealResourceManifest => "SealResourceManifest",
            Self::SendReadyAck => "SendReadyAck",
            Self::WaitBootBarrier => "WaitBootBarrier",
            Self::Finalize => "Finalize",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PostRegistrationAckState {
    Pending,
    FailureAttempted,
    ReadyAttempted,
    ReadySent,
}

/// Owns callback-addressable state until it moves into the active runtime.
///
/// Any other exit intentionally leaks the pinned allocation. This includes
/// unwinding: QEMU may already hold its address, and dropping it before the
/// process-fatal policy runs would create a dangling userdata pointer.
pub(super) struct CallbackStateRetention {
    registering: Option<Pin<Box<OwnedCallbackRuntimeState>>>,
    registered: Option<RequiredOwnedCallbacksRegistered>,
}

impl CallbackStateRetention {
    pub(super) fn new(state: Pin<Box<OwnedCallbackRuntimeState>>) -> Self {
        Self {
            registering: Some(state),
            registered: None,
        }
    }

    pub(super) fn registering_mut(
        &mut self,
    ) -> Result<Pin<&mut OwnedCallbackRuntimeState>, PluginRuntimeInstallError> {
        self.registering
            .as_mut()
            .map(|state| state.as_mut())
            .ok_or(PluginRuntimeInstallError::CallbackRegistrationAlreadyPromoted)
    }

    pub(super) fn promote(
        &mut self,
        registration_mask: OwnedCallbackRegistrationMask,
    ) -> Result<(), PluginRuntimeInstallError> {
        let state = self
            .registering
            .take()
            .ok_or(PluginRuntimeInstallError::CallbackRegistrationAlreadyPromoted)?;
        self.registered = Some(RequiredOwnedCallbacksRegistered::from_registered(
            state,
            registration_mask,
        ));
        Ok(())
    }

    pub(super) fn registered(
        &self,
    ) -> Result<&RequiredOwnedCallbacksRegistered, PluginRuntimeInstallError> {
        self.registered
            .as_ref()
            .ok_or(PluginRuntimeInstallError::CallbackRegistrationProofUnavailable)
    }

    pub(super) fn registered_mut(
        &mut self,
    ) -> Result<&mut RequiredOwnedCallbacksRegistered, PluginRuntimeInstallError> {
        self.registered
            .as_mut()
            .ok_or(PluginRuntimeInstallError::CallbackRegistrationProofUnavailable)
    }

    pub(super) fn into_registered(
        mut self,
    ) -> Result<RequiredOwnedCallbacksRegistered, PluginRuntimeInstallError> {
        self.registered
            .take()
            .ok_or(PluginRuntimeInstallError::CallbackRegistrationProofUnavailable)
    }
}

impl Drop for CallbackStateRetention {
    fn drop(&mut self) {
        if let Some(state) = self.registering.take() {
            std::mem::forget(state);
        }
        if let Some(registered) = self.registered.take() {
            std::mem::forget(registered);
        }
    }
}

/// Production callback registrar with reversible capability preflight.
///
/// Default launches install the full vCPU, time, network, block, and 9p set.
/// White-box launches fail during side-effect-free preflight until the required
/// trap and guest-memory callback ABI is represented by concrete function types.
pub(crate) struct FailClosedOwnedCallbackRegistrar {
    live_vcpu_time: LiveVcpuTimeCallbackRegistrar,
}

impl FailClosedOwnedCallbackRegistrar {
    pub(crate) const fn production(
        plugin_id: QemuPluginId,
        execution_model: crate::QemuPluginExecutionModel,
        target_architecture: crate::abi::QemuPluginTargetArchitecture,
        capabilities: &LiveInstallCapabilities,
    ) -> Self {
        Self {
            live_vcpu_time: LiveVcpuTimeCallbackRegistrar::new(
                plugin_id,
                execution_model,
                target_architecture,
                LiveVcpuTimeCallbackCapabilities {
                    icount_raw: capabilities.icount_raw,
                    force_vcpu_exit: capabilities.force_vcpu_exit,
                    force_vcpu_tb_exit: capabilities.force_vcpu_tb_exit,
                    idle_wake_wait: capabilities.idle_wake_wait,
                    request_vmstop: capabilities.request_vmstop,
                    inject_preemption: capabilities.inject_preemption,
                    clock_deadline_ps: capabilities.clock_deadline_ps,
                    advance_time_ticks: capabilities.advance_time_ticks,
                    register_vcpu_init: capabilities.register_vcpu_init,
                    register_vcpu_idle_resume: capabilities.register_vcpu_idle_resume,
                    register_control_boundary: capabilities.register_control_boundary,
                    register_control_boundary_needed: capabilities.register_control_boundary_needed,
                    register_sim_shmem_dispatch: capabilities.register_sim_shmem_dispatch,
                    register_sim_shmem_settlement: capabilities.register_sim_shmem_settlement,
                    register_time_advance_cb: capabilities.register_time_advance_cb,
                    arm_virtual_timer_witness: capabilities.arm_virtual_timer_witness,
                    query_virtual_timer_witness: capabilities.query_virtual_timer_witness,
                    register_net_tx: capabilities.register_net_tx,
                    net_inject: capabilities.net_inject,
                    register_block: capabilities.register_block,
                    register_block_event: capabilities.register_block_event,
                    register_block_wait: capabilities.register_block_wait,
                    register_ninep: capabilities.register_ninep,
                    register_accelerator: capabilities.register_accelerator,
                    fault_commands: capabilities.fault_commands,
                    request_shutdown: capabilities.request_shutdown,
                },
            ),
        }
    }
}

impl OwnedCallbackRegistrar for FailClosedOwnedCallbackRegistrar {
    fn preflight(&self, args: &PluginArgs) -> Result<(), OwnedCallbackRegistrationError> {
        self.live_vcpu_time.preflight(args)
    }

    fn register(
        &self,
        args: &PluginArgs,
        state: Pin<&mut OwnedCallbackRuntimeState>,
    ) -> Result<OwnedCallbackRegistrationMask, OwnedCallbackRegistrationError> {
        self.live_vcpu_time.register(args, state)
    }
}

/// Process-lifetime state retained after a successful plugin installation.
///
/// Production publication deliberately forgets this owner, so its mapping and
/// callback allocations remain valid whether the lifecycle reader is blocked,
/// the teardown worker is draining callbacks, or both have returned after
/// requesting QEMU shutdown. Non-published owners interrupt and join the reader,
/// then signal and join the teardown worker in [`Drop`] before Rust may release
/// any mapped callback state.
pub struct PluginRuntimeOwner {
    plugin_id: QemuPluginId,
    args: PluginArgs,
    control_interrupt: UnixStream,
    teardown_interrupt: mpsc::Sender<LiveRuntimeTeardownTrigger>,
    #[cfg(test)]
    pub(super) _retained_control: Option<ControlLifecycleStream<UnixStream>>,
    #[cfg(test)]
    _retained_teardown_receiver: Option<mpsc::Receiver<LiveRuntimeTeardownTrigger>>,
    control_reader: Option<std::thread::JoinHandle<()>>,
    teardown_worker: Option<std::thread::JoinHandle<()>>,
    _time_control: PluginTimeControlOwnership,
    pub(super) _callbacks: RequiredOwnedCallbacksRegistered,
    _boot_release: BootBarrierRelease,
    _ready: PluginRegistrationReady,
}

impl Drop for PluginRuntimeOwner {
    fn drop(&mut self) {
        let _shutdown = self.control_interrupt.shutdown(Shutdown::Both);
        if let Some(reader) = self.control_reader.take() {
            let _joined = reader.join();
        }
        let _interrupted =
            self.teardown_interrupt
                .send(LiveRuntimeTeardownTrigger::RunControlFault {
                    diagnostic: String::from(
                        "runtime owner dropped before process-lifetime shutdown",
                    ),
                });
        if let Some(worker) = self.teardown_worker.take() {
            let _joined = worker.join();
        }
    }
}

impl PluginRuntimeOwner {
    /// Returns the QEMU-assigned plugin identifier.
    #[must_use]
    pub const fn plugin_id(&self) -> QemuPluginId {
        self.plugin_id
    }

    /// Returns the validated launch arguments retained by this runtime.
    #[must_use]
    pub const fn args(&self) -> &PluginArgs {
        &self.args
    }
}

/// Returns whether a fully active runtime has been retained for process lifetime.
#[must_use]
pub fn active_runtime_is_published() -> bool {
    RUNTIME_STATE.load(Ordering::Acquire) == RUNTIME_ACTIVE
}

/// Exclusive ownership of the singleton runtime installation slot.
///
/// The reservation is acquired before protocol I/O. Dropping a reversible
/// reservation makes the slot vacant again. After an irreversible protocol or
/// QEMU side effect, dropping the reservation permanently marks the singleton
/// failed.
pub(crate) struct PluginRuntimeReservation {
    irreversible: bool,
    finished: bool,
}

impl PluginRuntimeReservation {
    pub(crate) const fn mark_irreversible(&mut self) {
        self.irreversible = true;
    }

    /// Retains the completed runtime and publishes the active state infallibly.
    ///
    /// Forgetting the owner is the production process-lifetime guarantee for
    /// QEMU callback userdata and for any worker that has not yet returned.
    /// The process exits after the worker's shutdown request, so neither the
    /// completed nor active worker can outlive the retained mapping.
    pub(crate) fn publish(mut self, runtime: PluginRuntimeOwner) {
        std::mem::forget(runtime);
        RUNTIME_STATE.store(RUNTIME_ACTIVE, Ordering::Release);
        self.finished = true;
    }
}

impl Drop for PluginRuntimeReservation {
    fn drop(&mut self) {
        if !self.finished {
            let terminal = if self.irreversible {
                RUNTIME_FAILED
            } else {
                RUNTIME_VACANT
            };
            RUNTIME_STATE.store(terminal, Ordering::Release);
        }
    }
}

/// Reserves the singleton runtime before any handshake or setup I/O.
///
/// # Errors
///
/// Returns [`PluginRuntimeInstallError::RuntimeAlreadyReserved`] when another
/// install is active or in progress, or an earlier install failed after an
/// irreversible protocol or QEMU side effect.
pub(crate) fn reserve_runtime() -> Result<PluginRuntimeReservation, PluginRuntimeInstallError> {
    RUNTIME_STATE
        .compare_exchange(
            RUNTIME_VACANT,
            RUNTIME_INSTALLING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .map_err(|_state| PluginRuntimeInstallError::RuntimeAlreadyReserved)?;
    Ok(PluginRuntimeReservation {
        irreversible: false,
        finished: false,
    })
}

/// Runs the fixed registration sequence and builds an active runtime owner.
///
/// # Errors
///
/// Returns [`PluginRuntimeInstallError`] only for failures proven to occur before
/// callback registration begins. Once the registrar is entered, any failure or
/// unwind retains callback-addressable state and terminates the process so QEMU
/// cannot unload a cdylib whose functions may remain in custom callback slots.
#[cfg(unix)]
pub(crate) fn install_live_runtime<R>(
    plugin_id: QemuPluginId,
    args: PluginArgs,
    capabilities: LiveInstallCapabilities,
    callback_registrar: &R,
    reservation: &mut PluginRuntimeReservation,
) -> Result<PluginRuntimeOwner, PluginRuntimeInstallError>
where
    R: OwnedCallbackRegistrar,
{
    install_live_runtime_with_fatal_policy(
        plugin_id,
        args,
        capabilities,
        callback_registrar,
        reservation,
        &AbortPostRegistrationFailure,
    )
}

#[cfg(unix)]
pub(super) fn install_live_runtime_with_fatal_policy<R, F>(
    plugin_id: QemuPluginId,
    args: PluginArgs,
    capabilities: LiveInstallCapabilities,
    callback_registrar: &R,
    reservation: &mut PluginRuntimeReservation,
    fatal_policy: &F,
) -> Result<PluginRuntimeOwner, PluginRuntimeInstallError>
where
    R: OwnedCallbackRegistrar,
    F: PostRegistrationFatalPolicy,
{
    let mut sequence = PluginRegistrationSequence::new();
    sequence
        .record_step(PluginRegistrationStep::ParseArguments)
        .map_err(registration_error)?;
    callback_registrar
        .preflight(&args)
        .map_err(|source| PluginRuntimeInstallError::OwnedCallbacks { source })?;

    let control_stream = crate::abi::duplicate_control_stream(args.sim_fd()).map_err(|source| {
        PluginRuntimeInstallError::DuplicateControlFd {
            fd: args.sim_fd(),
            source,
        }
    })?;
    let control_reader_fd = std::os::fd::AsRawFd::as_raw_fd(&control_stream);
    let control_interrupt = control_stream.try_clone().map_err(|source| {
        PluginRuntimeInstallError::DuplicateControlFd {
            fd: args.sim_fd(),
            source,
        }
    })?;
    let control_interrupt_fd = std::os::fd::AsRawFd::as_raw_fd(&control_interrupt);
    let mut control_stream = ControlLifecycleStream::connected_unix_stream(control_stream)
        .map_err(|source| PluginRuntimeInstallError::ControlLifecycle { source })?;
    reservation.mark_irreversible();
    let handshake = sequence
        .perform_control_handshake_lifecycle(&mut control_stream, &args)
        .map_err(registration_error)?;
    let time_control = sequence
        .request_time_control(capabilities.request_time_control)
        .map_err(registration_error)?;
    let setup = sequence
        .receive_setup_with_descriptors_lifecycle(&mut control_stream)
        .map_err(registration_error)?;
    let setup = {
        let mut setup_writer = PluginSetupWriter(&mut control_stream);
        sequence
            .prepare_setup_completion(&mut setup_writer, setup, handshake)
            .map_err(registration_error)?
    };

    let (teardown_sender, teardown_receiver) = mpsc::channel();
    let teardown_router = LiveRuntimeTeardownRouter::new(teardown_sender.clone());
    let callback_state = OwnedCallbackRuntimeState::pin(
        plugin_worker_mask(&args),
        setup,
        Arc::clone(&teardown_router),
        args.process_generation(),
        args.slot(),
        args.sim_fd(),
        control_reader_fd,
        control_interrupt_fd,
        args.inherited_fds(),
        capabilities.request_shutdown,
    );
    let mut post_registration_stage = PostRegistrationStage::RegisterCallbacks;
    let mut acknowledgement_state = PostRegistrationAckState::Pending;
    let post_registration = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut retained = CallbackStateRetention::new(callback_state);
        maybe_inject_post_registration_panic(post_registration_stage);
        let registration_mask =
            match callback_registrar.register(&args, retained.registering_mut()?) {
                Ok(registration_mask) => registration_mask,
                Err(source) => {
                    return Err(fail_owned_callback_registration_lifecycle(
                        &mut sequence,
                        &mut control_stream,
                        source,
                        &mut acknowledgement_state,
                    ));
                }
            };
        if let Err(source) = registration_mask.validate_for(&args) {
            return Err(fail_owned_callback_registration_lifecycle(
                &mut sequence,
                &mut control_stream,
                source,
                &mut acknowledgement_state,
            ));
        }
        retained.promote(registration_mask)?;

        post_registration_stage = PostRegistrationStage::RequireCallbackCapabilities;
        maybe_inject_post_registration_panic(post_registration_stage);
        let coverage_capabilities = if let Some(apis) = capabilities.basic_block_coverage {
            CoverageCapabilities::basic_blocks(apis)
        } else {
            CoverageCapabilities::none()
        };
        let callback_capabilities = match sequence.register_callbacks_with_exact_deadline(
            plugin_id,
            &args,
            retained.registered_mut()?,
            capabilities.clock_deadline_ps,
            capabilities.advance_time_ticks,
            coverage_capabilities,
        ) {
            Ok(capabilities) => capabilities,
            Err(source) => {
                return Err(fail_post_registration_before_ready_ack_lifecycle(
                    &mut control_stream,
                    registration_error(source),
                    &mut acknowledgement_state,
                ));
            }
        };

        post_registration_stage = PostRegistrationStage::RegisterWakeFd;
        maybe_inject_post_registration_panic(post_registration_stage);
        let wake_registration = {
            let mut setup_writer = PluginSetupWriter(&mut control_stream);
            sequence.register_wake_fd_after_callbacks(
                &mut setup_writer,
                retained.registered_mut()?,
                capabilities.register_wake_fd,
            )
        };
        if let Err(source) = wake_registration {
            acknowledgement_state = PostRegistrationAckState::FailureAttempted;
            return Err(registration_error(source));
        }

        post_registration_stage = PostRegistrationStage::AdmitFaultCapabilities;
        maybe_inject_post_registration_panic(post_registration_stage);
        if let Err(source) = retained.registered()?.admit_fault_capabilities() {
            return Err(fail_post_registration_before_ready_ack_lifecycle(
                &mut control_stream,
                PluginRuntimeInstallError::FaultCapabilityAdmission { source },
                &mut acknowledgement_state,
            ));
        }

        post_registration_stage = PostRegistrationStage::RegisterHotForkBarrier;
        maybe_inject_post_registration_panic(post_registration_stage);
        let barrier_status = (capabilities.register_hot_fork_barrier)(
            plugin_id,
            Some(crucible_qemu_plugin_hot_fork_barrier),
            retained.registered_mut()?.userdata(),
        );
        if barrier_status != 0 {
            return Err(fail_post_registration_before_ready_ack_lifecycle(
                &mut control_stream,
                PluginRuntimeInstallError::HotForkBarrierRejected {
                    status: barrier_status,
                },
                &mut acknowledgement_state,
            ));
        }

        post_registration_stage = PostRegistrationStage::RegisterHotForkChildRuntime;
        maybe_inject_post_registration_panic(post_registration_stage);
        let child_runtime_status = (capabilities.register_hot_fork_child_runtime)(
            plugin_id,
            Some(crucible_qemu_plugin_hot_fork_child_runtime),
            retained.registered_mut()?.userdata(),
        );
        if child_runtime_status != 0 {
            return Err(fail_post_registration_before_ready_ack_lifecycle(
                &mut control_stream,
                PluginRuntimeInstallError::HotForkChildRuntimeRejected {
                    status: child_runtime_status,
                },
                &mut acknowledgement_state,
            ));
        }

        post_registration_stage = PostRegistrationStage::SealResourceManifest;
        maybe_inject_post_registration_panic(post_registration_stage);
        let resource_manifest =
            match plugin_resource_manifest(plugin_id, &args, retained.registered()?) {
                Ok(manifest) => manifest,
                Err(error) => {
                    return Err(fail_post_registration_before_ready_ack_lifecycle(
                        &mut control_stream,
                        error,
                        &mut acknowledgement_state,
                    ));
                }
            };
        let manifest_status = (capabilities.register_resource_manifest)(&resource_manifest);
        if manifest_status != 0 {
            return Err(fail_post_registration_before_ready_ack_lifecycle(
                &mut control_stream,
                PluginRuntimeInstallError::ResourceManifestRejected {
                    status: manifest_status,
                },
                &mut acknowledgement_state,
            ));
        }

        post_registration_stage = PostRegistrationStage::SendReadyAck;
        maybe_inject_post_registration_panic(post_registration_stage);
        acknowledgement_state = PostRegistrationAckState::ReadyAttempted;
        let setup_ack = {
            let mut setup_writer = PluginSetupWriter(&mut control_stream);
            sequence
                .send_ready_setup_ack(
                    &mut setup_writer,
                    &callback_capabilities,
                    retained.registered()?,
                )
                .map_err(registration_error)?
        };
        control_stream
            .plugin_commit_ready_setup_ack()
            .map_err(|source| PluginRuntimeInstallError::ControlLifecycle { source })?;
        acknowledgement_state = PostRegistrationAckState::ReadySent;

        post_registration_stage = PostRegistrationStage::WaitBootBarrier;
        maybe_inject_post_registration_panic(post_registration_stage);
        let boot_release = sequence
            .wait_mapped_boot_barrier(setup_ack, retained.registered_mut()?, args.slot())
            .map_err(registration_error)?;

        post_registration_stage = PostRegistrationStage::Finalize;
        maybe_inject_post_registration_panic(post_registration_stage);
        sequence
            .record_step(PluginRegistrationStep::FirstVisibleInstruction)
            .map_err(registration_error)?;
        let ready = sequence.finish().map_err(registration_error)?;
        let callbacks_registered = retained.into_registered()?;

        Ok((callbacks_registered, boot_release, ready))
    }));

    match post_registration {
        Ok(Ok((callbacks_registered, boot_release, ready))) => {
            if let Err(source) = control_stream.enter_run_via_shared_memory() {
                fatal_policy.terminate(PluginRuntimeInstallError::ControlLifecycle { source });
            }
            #[cfg(not(test))]
            let (control_reader, teardown_worker) = {
                let teardown_handle =
                    match callbacks_registered.control_teardown_handle(args.slot()) {
                        Ok(handle) => handle,
                        Err(error) => fatal_policy.terminate(error),
                    };
                let request_shutdown = capabilities.request_shutdown;
                let teardown_workers = callbacks_registered.worker_quiescence();
                let teardown_worker = match std::thread::Builder::new()
                    .name(String::from("crucible-teardown"))
                    .spawn(move || {
                        run_runtime_thread_fail_loud("teardown worker", || {
                            run_teardown_worker(
                                teardown_receiver,
                                teardown_handle,
                                request_shutdown,
                                teardown_workers,
                            );
                        });
                    }) {
                    Ok(worker) => worker,
                    Err(source) => fatal_policy
                        .terminate(PluginRuntimeInstallError::TeardownWorkerSpawn { source }),
                };
                let reader_sender = teardown_sender.clone();
                let control_workers = callbacks_registered.worker_quiescence();
                let control_reader = match std::thread::Builder::new()
                    .name(String::from("crucible-run-control"))
                    .spawn(move || {
                        run_runtime_thread_fail_loud("RUN control reader", || {
                            let _delivered =
                                run_control_reader(control_stream, reader_sender, control_workers);
                        });
                    }) {
                    Ok(reader) => reader,
                    Err(source) => fatal_policy
                        .terminate(PluginRuntimeInstallError::ControlWorkerSpawn { source }),
                };
                (Some(control_reader), Some(teardown_worker))
            };
            #[cfg(test)]
            let (retained_control, control_reader, teardown_worker) =
                (Some(control_stream), None, None);
            Ok(PluginRuntimeOwner {
                plugin_id,
                args,
                control_interrupt,
                teardown_interrupt: teardown_sender,
                #[cfg(test)]
                _retained_control: retained_control,
                #[cfg(test)]
                _retained_teardown_receiver: Some(teardown_receiver),
                control_reader,
                teardown_worker,
                _time_control: time_control,
                _callbacks: callbacks_registered,
                _boot_release: boot_release,
                _ready: ready,
            })
        }
        Ok(Err(error)) => {
            let error = if acknowledgement_state == PostRegistrationAckState::Pending {
                fail_post_registration_before_ready_ack_lifecycle(
                    &mut control_stream,
                    error,
                    &mut acknowledgement_state,
                )
            } else {
                error
            };
            fatal_policy.terminate(error)
        }
        Err(_panic) => {
            let error = post_registration_panic_error_lifecycle(
                &mut control_stream,
                post_registration_stage,
                &mut acknowledgement_state,
            );
            fatal_policy.terminate(error)
        }
    }
}

pub(super) fn registration_error(
    source: PluginRegistrationSequenceError,
) -> PluginRuntimeInstallError {
    PluginRuntimeInstallError::Registration { source }
}

pub(super) fn fail_owned_callback_registration<W>(
    sequence: &mut PluginRegistrationSequence,
    control_stream: &mut W,
    source: OwnedCallbackRegistrationError,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    W: std::io::Write,
{
    let _failure = sequence.fail_step(
        PluginRegistrationStep::RegisterCallbacks,
        source.to_string(),
    );
    *acknowledgement_state = PostRegistrationAckState::FailureAttempted;
    match send_callback_registration_failure_ack(control_stream) {
        Ok(()) => PluginRuntimeInstallError::OwnedCallbacks { source },
        Err(ack_source) => PluginRuntimeInstallError::CallbackFailureAck {
            callback_source: Box::new(source),
            ack_source,
        },
    }
}

#[cfg(unix)]
pub(super) fn fail_owned_callback_registration_lifecycle<S>(
    sequence: &mut PluginRegistrationSequence,
    control_stream: &mut ControlLifecycleStream<S>,
    source: OwnedCallbackRegistrationError,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    S: std::io::Write,
{
    let mut writer = PluginSetupWriter(control_stream);
    fail_owned_callback_registration(sequence, &mut writer, source, acknowledgement_state)
}

pub(super) fn fail_post_registration_before_ready_ack<W>(
    control_stream: &mut W,
    error: PluginRuntimeInstallError,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    W: std::io::Write,
{
    let failure = error.to_string();
    *acknowledgement_state = PostRegistrationAckState::FailureAttempted;
    match send_callback_registration_failure_ack(control_stream) {
        Ok(()) => error,
        Err(ack_source) => PluginRuntimeInstallError::PostRegistrationFailureAck {
            failure,
            ack_source,
        },
    }
}

#[cfg(unix)]
pub(super) fn fail_post_registration_before_ready_ack_lifecycle<S>(
    control_stream: &mut ControlLifecycleStream<S>,
    error: PluginRuntimeInstallError,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    S: std::io::Write,
{
    let mut writer = PluginSetupWriter(control_stream);
    fail_post_registration_before_ready_ack(&mut writer, error, acknowledgement_state)
}

pub(super) fn post_registration_panic_error<W>(
    control_stream: &mut W,
    stage: PostRegistrationStage,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    W: std::io::Write,
{
    let panic_error = || {
        if stage == PostRegistrationStage::RegisterCallbacks {
            PluginRuntimeInstallError::CallbackRegistrationPanicked
        } else {
            PluginRuntimeInstallError::PostRegistrationPanicked {
                stage: stage.diagnostic(),
            }
        }
    };
    if *acknowledgement_state != PostRegistrationAckState::Pending {
        return panic_error();
    }

    *acknowledgement_state = PostRegistrationAckState::FailureAttempted;
    match send_callback_registration_failure_ack(control_stream) {
        Ok(()) => panic_error(),
        Err(ack_source) if stage == PostRegistrationStage::RegisterCallbacks => {
            PluginRuntimeInstallError::CallbackPanicFailureAck { ack_source }
        }
        Err(ack_source) => PluginRuntimeInstallError::PostRegistrationPanicFailureAck {
            stage: stage.diagnostic(),
            ack_source,
        },
    }
}

#[cfg(unix)]
pub(super) fn post_registration_panic_error_lifecycle<S>(
    control_stream: &mut ControlLifecycleStream<S>,
    stage: PostRegistrationStage,
    acknowledgement_state: &mut PostRegistrationAckState,
) -> PluginRuntimeInstallError
where
    S: std::io::Write,
{
    let mut writer = PluginSetupWriter(control_stream);
    post_registration_panic_error(&mut writer, stage, acknowledgement_state)
}
