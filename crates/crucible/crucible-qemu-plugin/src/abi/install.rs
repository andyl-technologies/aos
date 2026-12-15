//! Plugin install boundary validation, execution-model admission, and C entry trampoline.

use super::*;

pub(super) fn require_runtime_api<T>(
    symbol: Option<T>,
    name: &'static str,
) -> Result<T, QemuPluginAbiError> {
    symbol.ok_or(QemuPluginAbiError::RuntimeApiCapability { symbol: name })
}

/// Validates raw install arguments without dereferencing them.
///
/// # Errors
///
/// Returns [`QemuPluginAbiError`] when the `info` pointer is null, `argc` is
/// negative, or `argv` is null while `argc` is positive.
pub fn validate_install_boundary(
    info: *const QemuPluginInfo,
    argc: c_int,
    argv: *mut *mut c_char,
) -> Result<(), QemuPluginAbiError> {
    if info.is_null() {
        return Err(QemuPluginAbiError::MissingInfo);
    }
    if argc < 0 {
        return Err(QemuPluginAbiError::NegativeArgc { argc });
    }
    if argc > 0 && argv.is_null() {
        return Err(QemuPluginAbiError::MissingArgv { argc });
    }
    Ok(())
}

/// Parses the QEMU plugin argument vector into Crucible's typed launch args.
///
/// QEMU exposes comma-separated `-plugin` options to plugins as an argument
/// vector. This helper accepts both QEMU's split vector form and the testable
/// single-string form by joining argv entries with commas before feeding the
/// existing fail-closed parser.
///
/// # Errors
///
/// Returns [`QemuPluginAbiError`] when `argc`/`argv` violate the raw ABI
/// boundary, an argv entry is null or non-UTF-8, or the parsed plugin arguments
/// omit required Crucible keys such as `simfd` and `slot`.
///
/// # Safety
///
/// For positive `argc`, `argv` must point to at least `argc` live pointers to
/// NUL-terminated C strings for the duration of this call. Null pointer shapes
/// are rejected, but pointer provenance and allocation extent cannot be checked.
pub(crate) unsafe fn parse_install_plugin_args(
    argc: c_int,
    argv: *mut *mut c_char,
) -> Result<PluginArgs, QemuPluginAbiError> {
    if argc < 0 {
        return Err(QemuPluginAbiError::NegativeArgc { argc });
    }
    if argc > 0 && argv.is_null() {
        return Err(QemuPluginAbiError::MissingArgv { argc });
    }

    let argc = usize::try_from(argc).map_err(|_error| QemuPluginAbiError::NegativeArgc { argc })?;
    if argc == 0 {
        return Err(QemuPluginAbiError::PluginArgs {
            source: PluginArgsParseError::MissingRequiredKey {
                key: PLUGIN_ARG_SIMFD,
            },
        });
    }

    let mut raw_args = Vec::with_capacity(argc);
    for index in 0..argc {
        let arg = unsafe {
            // SAFETY: `argv` is non-null for positive `argc`, and QEMU provides
            // at least `argc` entries for the duration of `qemu_plugin_install`.
            *argv.add(index)
        };
        if arg.is_null() {
            return Err(QemuPluginAbiError::NullArgvEntry { index });
        }
        let arg = unsafe {
            // SAFETY: QEMU plugin argv entries are NUL-terminated C strings.
            CStr::from_ptr(arg)
        };
        let arg = arg
            .to_str()
            .map_err(|_error| QemuPluginAbiError::InvalidArgvUtf8 { index })?;
        raw_args.push(arg);
    }

    PluginArgs::parse(&raw_args.join(","))
        .map_err(|source| QemuPluginAbiError::PluginArgs { source })
}

/// Extracts and validates the execution model from QEMU install information.
///
/// # Errors
///
/// Returns [`QemuPluginAbiError::UnsupportedPluginApi`] when QEMU's API range
/// excludes [`QEMU_PLUGIN_API_VERSION`]. Returns
/// [`QemuPluginAbiError::NoVcpus`] or
/// [`QemuPluginAbiError::MultiThreadedTcg`] when the execution model violates
/// the plugin's single-threaded round-robin TCG contract.
pub(super) fn execution_model_from_qemu_info(
    info: &QemuPluginInfo,
    threading: QemuTcgThreading,
) -> Result<QemuPluginExecutionModel, QemuPluginAbiError> {
    validate_qemu_plugin_api_range(info)?;
    if !info.system_emulation {
        return Err(QemuPluginAbiError::NotSystemEmulation);
    }
    let smp_vcpus =
        u32::try_from(info.system.smp_vcpus).map_err(|_error| QemuPluginAbiError::NoVcpus)?;
    QemuPluginExecutionModel::validate(smp_vcpus, threading)
}

/// Required QEMU exports admitted by the sole runtime installation path.
#[derive(Clone, Copy)]
pub(crate) struct RequiredRuntimeApiSymbols {
    pub(crate) clock_deadline_ps: Option<QemuClockDeadlineFn>,
    pub(crate) advance_time_ticks: Option<QemuAdvanceTimeTicksFn>,
    pub(crate) inject_preemption: Option<QemuInjectPreemptionFn>,
    pub(crate) read_vcpu_regs: Option<QemuReadVcpuRegsFn>,
    pub(crate) read_rr_cursor: Option<QemuReadRrCursorFn>,
    pub(crate) icount_raw: Option<QemuIcountRawFn>,
    pub(crate) force_vcpu_exit: Option<QemuForceVcpuExitFn>,
    pub(crate) wait_idle_wake: Option<crate::QemuCrucibleWaitIdleWakeFn>,
    pub(crate) register_wake_fd: Option<QemuRegisterWakeFdFn>,
}

/// Builds runtime state after requiring every deterministic QEMU export.
///
/// # Errors
///
/// Returns [`QemuPluginAbiError`] when any required deterministic plugin export
/// or runtime API export is unavailable.
pub(crate) fn admit_required_runtime_apis(
    symbols: RequiredRuntimeApiSymbols,
) -> Result<PluginRuntimeApis, QemuPluginAbiError> {
    let _exact_deadline_reader = ExactDeadlineReader::require(symbols.clock_deadline_ps)
        .map_err(|source| QemuPluginAbiError::ExactDeadlineCapability { source })?;
    let _queued_idle_advance = QueuedIdleAdvance::require(symbols.advance_time_ticks)
        .map_err(|source| QemuPluginAbiError::QueuedIdleAdvanceCapability { source })?;
    let _preemption_injector = PluginPreemptionInjector::require(symbols.inject_preemption)
        .map_err(|source| QemuPluginAbiError::PreemptionInjectionCapability { source })?;
    let _vcpu_introspector =
        PluginVcpuIntrospector::require(symbols.read_vcpu_regs, symbols.read_rr_cursor)
            .map_err(|source| QemuPluginAbiError::VcpuIntrospectionCapability { source })?;
    let runtime_apis = PluginRuntimeApis::require(
        symbols.icount_raw,
        symbols.force_vcpu_exit,
        symbols.wait_idle_wake,
        symbols.register_wake_fd,
    )?;

    Ok(runtime_apis)
}

pub(super) fn observed_execution_model<F>(
    info: &QemuPluginInfo,
    resolve_single_threaded_rr: F,
) -> Result<QemuPluginExecutionModel, QemuPluginAbiError>
where
    F: FnOnce() -> Option<QemuSingleThreadedRrFn>,
{
    let execution_model =
        execution_model_from_qemu_info(info, QemuTcgThreading::SingleThreadedRoundRobin)?;
    let single_threaded_rr =
        resolve_single_threaded_rr().ok_or(QemuPluginAbiError::RuntimeApiCapability {
            symbol: QEMU_PLUGIN_SINGLE_THREADED_RR_SYMBOL,
        })?;
    if single_threaded_rr() != 1 {
        return Err(QemuPluginAbiError::MultiThreadedTcg);
    }
    Ok(execution_model)
}

/// Duplicates the inherited control descriptor into an owned Unix stream.
///
/// # Errors
///
/// Returns the operating-system error from `fcntl(F_DUPFD_CLOEXEC)` when the
/// inherited descriptor is invalid or cannot be duplicated.
#[cfg(unix)]
pub(crate) fn duplicate_control_stream(fd: c_int) -> std::io::Result<UnixStream> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` accepts an integer descriptor and either
    // fails without creating a resource or returns a new live owned descriptor.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a successful `F_DUPFD_CLOEXEC` return is a new descriptor whose
    // ownership is transferred exactly once into `OwnedFd`.
    let owned = unsafe { OwnedFd::from_raw_fd(duplicate) };
    Ok(UnixStream::from(owned))
}

#[cfg(unix)]
pub(super) struct OwnedInstallBoundary {
    args: PluginArgs,
    execution_model: QemuPluginExecutionModel,
    target_architecture: QemuPluginTargetArchitecture,
}

#[cfg(unix)]
/// Copies QEMU-owned install inputs into process-owned Rust values.
///
/// # Safety
///
/// `info` and the positive-length `argv` vector must satisfy the same lifetime,
/// layout, and NUL-termination contract as [`qemu_plugin_install`].
unsafe fn copy_install_boundary(
    info: *const QemuPluginInfo,
    argc: c_int,
    argv: *mut *mut c_char,
) -> Result<OwnedInstallBoundary, QemuPluginAbiError> {
    validate_install_boundary(info, argc, argv)?;
    // SAFETY: the caller guarantees the positive-length QEMU argument vector is
    // live and contains NUL-terminated entries for this install call.
    let args = unsafe { parse_install_plugin_args(argc, argv) }?;
    // SAFETY: boundary shape validation rejected null. QEMU's plugin ABI
    // guarantees a live info object; only scalar data is copied into owned state.
    let info = unsafe { &*info };
    let execution_model = observed_execution_model(info, resolve_qemu_single_threaded_rr_symbol)?;
    let target_architecture = target_architecture_from_qemu_info(info)?;
    Ok(OwnedInstallBoundary {
        args,
        execution_model,
        target_architecture,
    })
}

pub(super) fn target_architecture_from_qemu_info(
    info: &QemuPluginInfo,
) -> Result<QemuPluginTargetArchitecture, QemuPluginAbiError> {
    if info.target_name.is_null() {
        return Err(QemuPluginAbiError::MissingTargetName);
    }
    // SAFETY: QEMU guarantees `target_name` is a live NUL-terminated string for
    // the duration of the install callback.
    let target = unsafe { CStr::from_ptr(info.target_name) }
        .to_str()
        .map_err(|_source| QemuPluginAbiError::InvalidTargetNameUtf8)?;
    match target {
        "x86_64" => Ok(QemuPluginTargetArchitecture::X86_64),
        "aarch64" => Ok(QemuPluginTargetArchitecture::Aarch64),
        _ => Err(QemuPluginAbiError::UnsupportedTargetArchitecture {
            target: target.to_owned(),
        }),
    }
}

#[cfg(unix)]
pub(super) fn install_owned_boundary(
    plugin_id: QemuPluginId,
    boundary: OwnedInstallBoundary,
    reservation: &mut crate::runtime::PluginRuntimeReservation,
) -> Result<crate::PluginRuntimeOwner, crate::runtime::PluginLiveBoundaryError> {
    let clock_deadline_ps = resolve_qemu_clock_deadline_symbol();
    let advance_time_ticks = resolve_qemu_advance_time_ticks_symbol();
    let register_time_advance_cb = resolve_qemu_register_time_advance_cb_symbol();
    let arm_virtual_timer_witness = resolve_qemu_arm_virtual_timer_witness_symbol();
    let query_virtual_timer_witness = resolve_qemu_query_virtual_timer_witness_symbol();
    let inject_preemption = resolve_qemu_inject_preemption_symbol();
    let read_vcpu_regs = resolve_qemu_read_vcpu_regs_symbol();
    let read_rr_cursor = resolve_qemu_rr_cursor_symbol();
    let icount_raw = resolve_qemu_icount_raw_symbol();
    let force_vcpu_exit = resolve_qemu_force_vcpu_exit_symbol();
    let force_vcpu_tb_exit = resolve_qemu_force_vcpu_tb_exit_symbol();
    let wait_idle_wake = resolve_qemu_crucible_wait_idle_wake_symbol();
    let request_vmstop = resolve_qemu_request_vmstop_symbol();
    let register_wake_fd = resolve_qemu_register_wake_fd_symbol();
    let register_resource_manifest = require_runtime_api(
        resolve_qemu_register_resource_manifest_symbol(),
        QEMU_PLUGIN_REGISTER_RESOURCE_MANIFEST_SYMBOL,
    )?;
    let register_hot_fork_barrier = require_runtime_api(
        resolve_qemu_register_hot_fork_barrier_symbol(),
        QEMU_PLUGIN_REGISTER_HOT_FORK_BARRIER_SYMBOL,
    )?;
    let register_hot_fork_child_runtime = require_runtime_api(
        resolve_qemu_register_hot_fork_child_runtime_symbol(),
        QEMU_PLUGIN_REGISTER_HOT_FORK_CHILD_RUNTIME_SYMBOL,
    )?;
    let request_shutdown = resolve_qemu_request_shutdown_symbol();
    let set_process_generation = resolve_qemu_set_process_generation_symbol();
    let register_vcpu_init = resolve_qemu_register_vcpu_init_cb_symbol();
    let register_vcpu_idle_resume = resolve_qemu_register_vcpu_idle_resume_cb_symbol();
    let register_control_boundary = resolve_qemu_register_control_boundary_cb_symbol();
    let register_control_boundary_needed =
        resolve_qemu_register_control_boundary_needed_cb_symbol();
    let register_sim_shmem_dispatch = resolve_qemu_register_sim_shmem_dispatch_cb_symbol();
    let register_sim_shmem_settlement = resolve_qemu_register_sim_shmem_settlement_cb_symbol();
    let register_net_tx = crate::resolve_qemu_register_net_tx_cb_symbol();
    let net_inject = crate::resolve_qemu_net_inject_symbol();
    let register_block = resolve_qemu_register_blk_cb_symbol();
    let register_block_event = resolve_qemu_register_blk_event_cb_symbol();
    let register_block_wait = resolve_qemu_register_blk_wait_cb_symbol();
    let register_ninep = resolve_qemu_register_9p_cb_symbol();
    let register_accelerator = resolve_qemu_register_accelerator_cb_symbol();
    let fault_commands = crate::fault_command::QemuFaultCommandApis::resolve()
        .map_err(|source| QemuPluginAbiError::FaultCommandCapability { source })?;
    let runtime_apis = admit_required_runtime_apis(RequiredRuntimeApiSymbols {
        clock_deadline_ps,
        advance_time_ticks,
        inject_preemption,
        read_vcpu_regs,
        read_rr_cursor,
        icount_raw,
        force_vcpu_exit,
        wait_idle_wake,
        register_wake_fd,
    })?;
    let request_shutdown =
        require_runtime_api(request_shutdown, QEMU_PLUGIN_REQUEST_SHUTDOWN_SYMBOL)?;
    let request_vmstop = require_runtime_api(request_vmstop, QEMU_PLUGIN_REQUEST_VMSTOP_SYMBOL)?;
    let set_process_generation = require_runtime_api(
        set_process_generation,
        QEMU_PLUGIN_SET_PROCESS_GENERATION_SYMBOL,
    )?;
    let generation_status = set_process_generation(boundary.args.process_generation());
    if generation_status != 0 {
        return Err(QemuPluginAbiError::ProcessGenerationProvision {
            generation: boundary.args.process_generation(),
            status: generation_status,
        }
        .into());
    }
    let basic_block_coverage = if boundary.args.coverage().is_on() {
        Some(resolve_qemu_basic_block_coverage_apis()?)
    } else {
        None
    };
    let capabilities = crate::runtime::LiveInstallCapabilities {
        icount_raw: runtime_apis.icount_raw(),
        force_vcpu_exit: runtime_apis.force_vcpu_exit(),
        force_vcpu_tb_exit,
        idle_wake_wait: runtime_apis.idle_wake_wait(),
        request_vmstop,
        inject_preemption,
        request_time_control: resolve_qemu_request_time_control_symbol(),
        clock_deadline_ps,
        advance_time_ticks,
        register_time_advance_cb,
        arm_virtual_timer_witness,
        query_virtual_timer_witness,
        register_wake_fd: runtime_apis.register_wake_fd(),
        register_resource_manifest,
        register_hot_fork_barrier,
        register_hot_fork_child_runtime,
        request_shutdown,
        basic_block_coverage,
        register_vcpu_init,
        register_vcpu_idle_resume,
        register_control_boundary,
        register_control_boundary_needed,
        register_sim_shmem_dispatch,
        register_sim_shmem_settlement,
        register_net_tx,
        net_inject,
        register_block,
        register_block_event,
        register_block_wait,
        register_ninep,
        register_accelerator,
        fault_commands,
    };
    let callback_registrar = crate::runtime::FailClosedOwnedCallbackRegistrar::production(
        plugin_id,
        boundary.execution_model,
        boundary.target_architecture,
        &capabilities,
    );
    crate::runtime::install_live_runtime(
        plugin_id,
        boundary.args,
        capabilities,
        &callback_registrar,
        reservation,
    )
    .map_err(Into::into)
}

pub(super) fn validate_qemu_plugin_api_range(
    info: &QemuPluginInfo,
) -> Result<(), QemuPluginAbiError> {
    if info.version.min > QEMU_PLUGIN_API_VERSION || info.version.cur < QEMU_PLUGIN_API_VERSION {
        return Err(QemuPluginAbiError::UnsupportedPluginApi {
            min: info.version.min,
            cur: info.version.cur,
            required: QEMU_PLUGIN_API_VERSION,
        });
    }
    Ok(())
}

/// QEMU plugin API version exported for QEMU's loader compatibility check.
#[unsafe(no_mangle)]
pub static qemu_plugin_version: c_int = QEMU_PLUGIN_API_VERSION;

/// QEMU `cdylib` install entry point.
///
/// The install path validates the raw ABI shape and execution model, requires
/// every deterministic QEMU capability, and executes the typed control/setup
/// sequence. It fails closed at callback registration until every plugin-owned
/// device adapter is live; only a fully registered runtime may acknowledge
/// readiness and be retained for process lifetime.
///
/// # Safety
///
/// `info` must point to a live QEMU 11.1.1 `qemu_info_t` for the duration of
/// this call. When `argc` is positive, `argv` must point to at least `argc`
/// live pointers to NUL-terminated C strings for the same duration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn qemu_plugin_install(
    id: QemuPluginId,
    info: *const QemuPluginInfo,
    argc: c_int,
    argv: *mut *mut c_char,
) -> c_int {
    #[cfg(unix)]
    {
        run_install_trampoline(|| {
            let mut reservation = crate::runtime::reserve_runtime()?;
            // SAFETY: the exported function's caller contract guarantees the
            // QEMU info and argv allocations remain live for this call.
            let boundary = unsafe { copy_install_boundary(info, argc, argv) }?;
            let runtime = install_owned_boundary(id, boundary, &mut reservation)?;
            reservation.publish(runtime);
            Ok(())
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (id, info, argc, argv);
        QEMU_PLUGIN_INSTALL_ERROR
    }
}

#[cfg(unix)]
pub(super) fn run_install_trampoline<F>(install: F) -> c_int
where
    F: FnOnce() -> Result<(), crate::runtime::PluginLiveBoundaryError>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(install)) {
        Ok(Ok(())) => QEMU_PLUGIN_INSTALL_OK,
        Ok(Err(error)) => {
            crate::runtime::emit_install_failure_diagnostic(&error);
            QEMU_PLUGIN_INSTALL_ERROR
        }
        Err(_panic) => {
            use std::io::Write as _;

            let _write_result = std::io::stderr()
                .lock()
                .write_all(b"crucible-qemu-plugin: install panicked; registration aborted\n");
            QEMU_PLUGIN_INSTALL_ERROR
        }
    }
}
