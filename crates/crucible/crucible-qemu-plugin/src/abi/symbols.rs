//! Dynamic `dlsym` symbol resolvers for QEMU plugin ABI entry points.

use super::*;

/// Resolves QEMU's required exact-deadline export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_clock_deadline_symbol() -> Option<QemuClockDeadlineFn> {
    // SAFETY: The symbol name is a static NUL-terminated byte string. `dlsym`
    // returns either null or a process symbol address. QEMU's patch defines this
    // symbol with the exact `extern "C" fn() -> i64` ABI used by
    // `QemuClockDeadlineFn`; callers fail closed when the symbol is absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CLOCK_DEADLINE_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_clock_deadline_ps`, whose patched QEMU declaration is
        // `int64_t qemu_plugin_clock_deadline_ps(void)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuClockDeadlineFn>(symbol) })
    }
}

/// Resolves QEMU's required exact-deadline export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_clock_deadline_symbol() -> Option<QemuClockDeadlineFn> {
    None
}

/// Resolves QEMU's required queued idle-advance export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_advance_time_ticks_symbol() -> Option<QemuAdvanceTimeTicksFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C" fn(i64) -> c_int` ABI used by
    // `QemuAdvanceTimeTicksFn`; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_ADVANCE_TIME_TICKS_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_advance_time_ticks`, whose patched QEMU
        // declaration is `int qemu_plugin_advance_time_ticks(int64_t)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuAdvanceTimeTicksFn>(symbol) })
    }
}

/// Resolves QEMU's required queued idle-advance export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_advance_time_ticks_symbol() -> Option<QemuAdvanceTimeTicksFn> {
    None
}

/// Resolves QEMU's required queued-advance completion registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_time_advance_cb_symbol() -> Option<QemuRegisterTimeAdvanceCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C"` registration ABI used by
    // `QemuRegisterTimeAdvanceCbFn`; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_TIME_ADVANCE_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_register_time_advance_cb`, whose patched QEMU declaration
        // accepts the matching callback and userdata pointer and returns `int`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterTimeAdvanceCbFn>(symbol) })
    }
}

/// Resolves QEMU's required virtual-timer witness arm export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_arm_virtual_timer_witness_symbol() -> Option<QemuArmVirtualTimerWitnessFn> {
    // SAFETY: the static name is NUL-terminated. A non-null symbol is interpreted
    // with the exact patched-QEMU declaration documented by the Rust type.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CRUCIBLE_ARM_VIRTUAL_TIMER_WITNESS_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: patched QEMU exports this exact C function signature.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuArmVirtualTimerWitnessFn>(symbol) })
    }
}

/// Resolves QEMU's required virtual-timer witness arm export.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_arm_virtual_timer_witness_symbol() -> Option<QemuArmVirtualTimerWitnessFn>
{
    None
}

/// Resolves QEMU's required completed virtual-timer witness query export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_query_virtual_timer_witness_symbol() -> Option<QemuQueryVirtualTimerWitnessFn> {
    // SAFETY: the static name is NUL-terminated. A non-null symbol is interpreted
    // with the exact patched-QEMU declaration documented by the Rust type.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CRUCIBLE_QUERY_VIRTUAL_TIMER_WITNESS_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: patched QEMU exports this exact C function signature.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuQueryVirtualTimerWitnessFn>(symbol) })
    }
}

/// Resolves QEMU's required completed virtual-timer witness query export.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_query_virtual_timer_witness_symbol()
-> Option<QemuQueryVirtualTimerWitnessFn> {
    None
}

/// Resolves QEMU's required queued-advance completion registration export.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_time_advance_cb_symbol() -> Option<QemuRegisterTimeAdvanceCbFn> {
    None
}

/// Resolves QEMU's one-shot idle wake wait from the loaded process.
#[cfg(unix)]
#[must_use]
pub(crate) fn resolve_qemu_crucible_wait_idle_wake_symbol()
-> Option<crate::QemuCrucibleWaitIdleWakeFn> {
    // SAFETY: dlsym receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. Patched QEMU declares this name
    // with the exact QemuCrucibleWaitIdleWakeFn ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CRUCIBLE_WAIT_IDLE_WAKE_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null symbol was resolved under the exact exported
        // name whose C declaration matches QemuCrucibleWaitIdleWakeFn.
        Some(unsafe {
            std::mem::transmute::<*mut c_void, crate::QemuCrucibleWaitIdleWakeFn>(symbol)
        })
    }
}

/// Resolves no QEMU idle wake wait outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub(crate) const fn resolve_qemu_crucible_wait_idle_wake_symbol()
-> Option<crate::QemuCrucibleWaitIdleWakeFn> {
    None
}

/// Resolves QEMU's required commanded-preemption export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_inject_preemption_symbol() -> Option<QemuInjectPreemptionFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact
    // `extern "C" fn(u64, u64, u64, c_uint, u32, u32, u32) -> c_int` ABI used
    // by `QemuInjectPreemptionFn`; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_INJECT_PREEMPTION_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_inject_preemption`, whose patched QEMU declaration
        // matches `QemuInjectPreemptionFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuInjectPreemptionFn>(symbol) })
    }
}

/// Resolves QEMU's required commanded-preemption export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_inject_preemption_symbol() -> Option<QemuInjectPreemptionFn> {
    None
}

/// Resolves QEMU's required per-vCPU register export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_read_vcpu_regs_symbol() -> Option<QemuReadVcpuRegsFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `QemuReadVcpuRegsFn` ABI used by the safe wrapper; callers
    // fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_READ_VCPU_REGS_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for `qemu_plugin_read_vcpu_regs`,
        // whose patched QEMU declaration matches `QemuReadVcpuRegsFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuReadVcpuRegsFn>(symbol) })
    }
}

/// Resolves QEMU's required per-vCPU register export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_read_vcpu_regs_symbol() -> Option<QemuReadVcpuRegsFn> {
    None
}

/// Resolves QEMU's required round-robin cursor export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_rr_cursor_symbol() -> Option<QemuReadRrCursorFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `QemuReadRrCursorFn` ABI used by the safe wrapper; callers
    // fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_RR_CURSOR_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for `qemu_plugin_rr_cursor`,
        // whose patched QEMU declaration matches `QemuReadRrCursorFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuReadRrCursorFn>(symbol) })
    }
}

/// Resolves QEMU's required round-robin cursor export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_rr_cursor_symbol() -> Option<QemuReadRrCursorFn> {
    None
}

/// Resolves QEMU's raw-icount read export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_icount_raw_symbol() -> Option<QemuIcountRawFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C" fn() -> u64` ABI used by
    // `QemuIcountRawFn`; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_ICOUNT_RAW_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for `qemu_plugin_icount_raw`,
        // whose patched QEMU declaration is `uint64_t qemu_plugin_icount_raw(void)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuIcountRawFn>(symbol) })
    }
}

/// Resolves QEMU's raw-icount read export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_icount_raw_symbol() -> Option<QemuIcountRawFn> {
    None
}

/// Resolves QEMU's authoritative exact simulated-tick export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_sim_tick_observed_symbol() -> Option<QemuSimTickObservedFn> {
    // SAFETY: The name is static and QEMU exports this exact C function ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_SIM_TICK_OBSERVED_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: The patched QEMU declaration returns int64_t and takes no arguments.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuSimTickObservedFn>(symbol) })
    }
}

/// Resolves QEMU's authoritative exact simulated-tick export.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_sim_tick_observed_symbol() -> Option<QemuSimTickObservedFn> {
    None
}

/// Resolves QEMU's current-vCPU exit export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_force_vcpu_exit_symbol() -> Option<QemuForceVcpuExitFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C" fn()` ABI used by `QemuForceVcpuExitFn`;
    // callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_FORCE_VCPU_EXIT_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_force_vcpu_exit`, whose patched QEMU declaration is
        // `void qemu_plugin_force_vcpu_exit(void)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuForceVcpuExitFn>(symbol) })
    }
}

/// Resolves QEMU's current-vCPU exit export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_force_vcpu_exit_symbol() -> Option<QemuForceVcpuExitFn> {
    None
}

/// Resolves QEMU's immediate translation-block exit export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_force_vcpu_tb_exit_symbol() -> Option<QemuForceVcpuTbExitFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C" fn() -> c_int` ABI used by
    // `QemuForceVcpuTbExitFn`.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CRUCIBLE_FORCE_VCPU_TB_EXIT_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_crucible_force_vcpu_tb_exit`, whose patched QEMU
        // declaration is `int qemu_plugin_crucible_force_vcpu_tb_exit(void)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuForceVcpuTbExitFn>(symbol) })
    }
}

/// Resolves QEMU's immediate translation-block exit export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_force_vcpu_tb_exit_symbol() -> Option<QemuForceVcpuTbExitFn> {
    None
}

/// Resolves QEMU's native VM-stop request export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_request_vmstop_symbol() -> Option<QemuRequestVmstopFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The QEMU
    // patch defines the symbol with the exact `extern "C" fn() -> c_int` ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REQUEST_VMSTOP_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null symbol has the declaration documented above.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRequestVmstopFn>(symbol) })
    }
}

/// Resolves QEMU's native VM-stop request export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_request_vmstop_symbol() -> Option<QemuRequestVmstopFn> {
    None
}

/// Resolves QEMU's immutable process-generation provisioning export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_set_process_generation_symbol() -> Option<QemuSetProcessGenerationFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The QEMU
    // patch exports the exact `extern "C" fn(u64) -> c_int` ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_SET_PROCESS_GENERATION_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null symbol has the declaration documented above.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuSetProcessGenerationFn>(symbol) })
    }
}

/// Resolves QEMU's immutable process-generation provisioning export.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_set_process_generation_symbol() -> Option<QemuSetProcessGenerationFn> {
    None
}

/// Resolves QEMU's wake-fd registration export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_wake_fd_symbol() -> Option<QemuRegisterWakeFdFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `extern "C" fn(c_int) -> c_int` ABI used by
    // `QemuRegisterWakeFdFn`; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_WAKE_FD_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_register_wake_fd`, whose patched QEMU declaration is
        // `int qemu_plugin_register_wake_fd(int)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterWakeFdFn>(symbol) })
    }
}

/// Resolves QEMU's wake-fd registration export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_wake_fd_symbol() -> Option<QemuRegisterWakeFdFn> {
    None
}

/// Resolves QEMU's fixed plugin resource-manifest registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_resource_manifest_symbol() -> Option<QemuRegisterResourceManifestFn> {
    let symbol = resolve_process_symbol(QEMU_PLUGIN_REGISTER_RESOURCE_MANIFEST_SYMBOL_C);
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address was resolved by the exact patched-QEMU
        // symbol whose C structure and return type match this ABI declaration.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterResourceManifestFn>(symbol) })
    }
}

/// Returns no resource-manifest registration export on non-Unix hosts.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_resource_manifest_symbol()
-> Option<QemuRegisterResourceManifestFn> {
    None
}

/// Resolves QEMU's reversible hot-fork callback-barrier registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_hot_fork_barrier_symbol() -> Option<QemuRegisterHotForkBarrierFn> {
    let symbol = resolve_process_symbol(QEMU_PLUGIN_REGISTER_HOT_FORK_BARRIER_SYMBOL_C);
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address was resolved by the exact patched-QEMU
        // symbol whose callback and argument types match this ABI declaration.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterHotForkBarrierFn>(symbol) })
    }
}

/// Returns no hot-fork barrier registration export on non-Unix hosts.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_hot_fork_barrier_symbol() -> Option<QemuRegisterHotForkBarrierFn>
{
    None
}

/// Resolves QEMU's fork-child runtime registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_hot_fork_child_runtime_symbol()
-> Option<QemuRegisterHotForkChildRuntimeFn> {
    let symbol = resolve_process_symbol(QEMU_PLUGIN_REGISTER_HOT_FORK_CHILD_RUNTIME_SYMBOL_C);
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address was resolved by the exact patched-QEMU
        // symbol whose callback and argument types match this ABI declaration.
        Some(unsafe {
            std::mem::transmute::<*mut c_void, QemuRegisterHotForkChildRuntimeFn>(symbol)
        })
    }
}

/// Returns no fork-child runtime registration export on non-Unix hosts.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_hot_fork_child_runtime_symbol()
-> Option<QemuRegisterHotForkChildRuntimeFn> {
    None
}

/// Resolves QEMU's plugin-initiated shutdown export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_request_shutdown_symbol() -> Option<QemuRequestShutdownFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or the patched QEMU function declared as `void (int)`.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REQUEST_SHUTDOWN_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address was resolved by the exact QEMU export
        // name whose C argument and return types match this Rust alias.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRequestShutdownFn>(symbol) })
    }
}

/// Resolves QEMU's plugin-initiated shutdown export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_request_shutdown_symbol() -> Option<QemuRequestShutdownFn> {
    None
}

#[cfg(unix)]
fn resolve_process_symbol(symbol_name: &'static [u8]) -> *mut c_void {
    // SAFETY: every caller supplies a static NUL-terminated symbol name. The
    // returned address is checked for null and converted only to the exact ABI
    // type declared by QEMU 11's public plugin header.
    unsafe { libc::dlsym(libc::RTLD_DEFAULT, symbol_name.as_ptr().cast()) }
}

/// Resolves the complete QEMU API for live basic-block coverage.
///
/// # Errors
///
/// Returns [`QemuPluginAbiError::RuntimeApiCapability`] when any required
/// translation, execution, metadata, exact-icount, or flush symbol is absent.
#[cfg(unix)]
pub(crate) fn resolve_qemu_basic_block_coverage_apis()
-> Result<crate::QemuBasicBlockCoverageApis, QemuPluginAbiError> {
    let register_tb_trans_cb =
        resolve_process_symbol(QEMU_PLUGIN_REGISTER_VCPU_TB_TRANS_CB_SYMBOL_C);
    let register_tb_exec_cond_cb =
        resolve_process_symbol(QEMU_PLUGIN_REGISTER_VCPU_TB_EXEC_COND_CB_SYMBOL_C);
    let tb_vaddr = resolve_process_symbol(QEMU_PLUGIN_TB_VADDR_SYMBOL_C);
    let tb_n_insns = resolve_process_symbol(QEMU_PLUGIN_TB_N_INSNS_SYMBOL_C);
    let tb_get_insn = resolve_process_symbol(QEMU_PLUGIN_TB_GET_INSN_SYMBOL_C);
    let insn_size = resolve_process_symbol(QEMU_PLUGIN_INSN_SIZE_SYMBOL_C);
    let icount_at_tb_entry = resolve_process_symbol(QEMU_PLUGIN_ICOUNT_AT_TB_ENTRY_SYMBOL_C);
    let register_flush_cb = resolve_process_symbol(QEMU_PLUGIN_REGISTER_FLUSH_CB_SYMBOL_C);
    let scoreboard_new = resolve_process_symbol(QEMU_PLUGIN_SCOREBOARD_NEW_SYMBOL_C);
    let scoreboard_free = resolve_process_symbol(QEMU_PLUGIN_SCOREBOARD_FREE_SYMBOL_C);
    let u64_set = resolve_process_symbol(QEMU_PLUGIN_U64_SET_SYMBOL_C);
    let num_vcpus = resolve_process_symbol(QEMU_PLUGIN_NUM_VCPUS_SYMBOL_C);
    let require = |symbol: *mut c_void, name| {
        if symbol.is_null() {
            Err(QemuPluginAbiError::RuntimeApiCapability { symbol: name })
        } else {
            Ok(symbol)
        }
    };
    let register_tb_trans_cb = require(
        register_tb_trans_cb,
        crate::QEMU_PLUGIN_REGISTER_VCPU_TB_TRANS_CB_SYMBOL,
    )?;
    let register_tb_exec_cond_cb = require(
        register_tb_exec_cond_cb,
        crate::QEMU_PLUGIN_REGISTER_VCPU_TB_EXEC_COND_CB_SYMBOL,
    )?;
    let tb_vaddr = require(tb_vaddr, crate::QEMU_PLUGIN_TB_VADDR_SYMBOL)?;
    let tb_n_insns = require(tb_n_insns, crate::QEMU_PLUGIN_TB_N_INSNS_SYMBOL)?;
    let tb_get_insn = require(tb_get_insn, crate::QEMU_PLUGIN_TB_GET_INSN_SYMBOL)?;
    let insn_size = require(insn_size, crate::QEMU_PLUGIN_INSN_SIZE_SYMBOL)?;
    let icount_at_tb_entry = require(
        icount_at_tb_entry,
        crate::QEMU_PLUGIN_ICOUNT_AT_TB_ENTRY_SYMBOL,
    )?;
    let register_flush_cb = require(
        register_flush_cb,
        crate::QEMU_PLUGIN_REGISTER_FLUSH_CB_SYMBOL,
    )?;
    let scoreboard_new = require(scoreboard_new, crate::QEMU_PLUGIN_SCOREBOARD_NEW_SYMBOL)?;
    let scoreboard_free = require(scoreboard_free, crate::QEMU_PLUGIN_SCOREBOARD_FREE_SYMBOL)?;
    let u64_set = require(u64_set, crate::QEMU_PLUGIN_U64_SET_SYMBOL)?;
    let num_vcpus = require(num_vcpus, crate::QEMU_PLUGIN_NUM_VCPUS_SYMBOL)?;

    // SAFETY: all non-null addresses were resolved by their exact QEMU 11.1.1
    // public-plugin symbol names and are converted to matching `extern "C"`
    // function-pointer types.
    Ok(unsafe {
        crate::QemuBasicBlockCoverageApis::new(
            std::mem::transmute::<*mut c_void, crate::QemuRegisterVcpuTbTransCbFn>(
                register_tb_trans_cb,
            ),
            std::mem::transmute::<*mut c_void, crate::QemuRegisterVcpuTbExecCondCbFn>(
                register_tb_exec_cond_cb,
            ),
            std::mem::transmute::<*mut c_void, crate::QemuTbVaddrFn>(tb_vaddr),
            std::mem::transmute::<*mut c_void, crate::QemuTbNInsnsFn>(tb_n_insns),
            std::mem::transmute::<*mut c_void, crate::QemuTbGetInsnFn>(tb_get_insn),
            std::mem::transmute::<*mut c_void, crate::QemuInsnSizeFn>(insn_size),
            std::mem::transmute::<*mut c_void, crate::QemuIcountAtTbEntryFn>(icount_at_tb_entry),
            std::mem::transmute::<*mut c_void, crate::QemuRegisterFlushCbFn>(register_flush_cb),
            std::mem::transmute::<*mut c_void, crate::QemuPluginScoreboardNewFn>(scoreboard_new),
            std::mem::transmute::<*mut c_void, crate::QemuPluginScoreboardFreeFn>(scoreboard_free),
            std::mem::transmute::<*mut c_void, crate::QemuPluginU64SetFn>(u64_set),
            std::mem::transmute::<*mut c_void, crate::QemuPluginNumVcpusFn>(num_vcpus),
        )
    })
}

/// Reports that live basic-block coverage is unavailable off Unix.
///
/// # Errors
///
/// Always returns [`QemuPluginAbiError::RuntimeApiCapability`] because the
/// process-symbol lookup used by the live QEMU plugin is Unix-only.
#[cfg(not(unix))]
pub(crate) const fn resolve_qemu_basic_block_coverage_apis()
-> Result<crate::QemuBasicBlockCoverageApis, QemuPluginAbiError> {
    Err(QemuPluginAbiError::RuntimeApiCapability {
        symbol: crate::QEMU_PLUGIN_REGISTER_VCPU_TB_TRANS_CB_SYMBOL,
    })
}

/// Resolves QEMU's shmem block callback registration export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_blk_cb_symbol() -> Option<QemuRegisterBlkCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `QemuRegisterBlkCbFn` ABI; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_BLK_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_register_blk_cb`, whose patched QEMU declaration
        // matches `QemuRegisterBlkCbFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterBlkCbFn>(symbol) })
    }
}

/// Resolves QEMU's shmem block callback registration export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_blk_cb_symbol() -> Option<QemuRegisterBlkCbFn> {
    None
}

/// Resolves QEMU's asynchronous block transport-event registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_blk_event_cb_symbol() -> Option<QemuRegisterBlkEventCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The atomic
    // Crucible integration patch exports this exact function-pointer ABI, and
    // live install fails closed if the symbol is absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_BLK_EVENT_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null symbol has the exact patched-QEMU declaration
        // represented by `QemuRegisterBlkEventCbFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterBlkEventCbFn>(symbol) })
    }
}

/// Reports that asynchronous block event registration is unavailable off Unix.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_blk_event_cb_symbol() -> Option<QemuRegisterBlkEventCbFn> {
    None
}

/// Resolves QEMU's shmem block device-wait registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_blk_wait_cb_symbol() -> Option<QemuRegisterBlkWaitCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. The atomic Crucible integration
    // patch defines the exact `QemuRegisterBlkWaitCbFn` ABI; callers fail closed
    // when it is absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_BLK_WAIT_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address is the exact block-wait registration
        // symbol whose C declaration matches `QemuRegisterBlkWaitCbFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterBlkWaitCbFn>(symbol) })
    }
}

/// Reports that QEMU's shmem block device-wait registration is unavailable.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_blk_wait_cb_symbol() -> Option<QemuRegisterBlkWaitCbFn> {
    None
}

/// Resolves QEMU's deterministic accelerator registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_accelerator_cb_symbol() -> Option<QemuRegisterAcceleratorCbFn> {
    // SAFETY: the static name is NUL terminated; the atomic Crucible
    // integration patch exports the exact C declaration represented by
    // `QemuRegisterAcceleratorCbFn`.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_ACCELERATOR_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the resolved non-null symbol has the exact patched-QEMU ABI.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterAcceleratorCbFn>(symbol) })
    }
}

/// Reports that accelerator registration is unavailable off Unix.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_accelerator_cb_symbol() -> Option<QemuRegisterAcceleratorCbFn> {
    None
}

/// Resolves QEMU's shmem 9p callback registration export from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_9p_cb_symbol() -> Option<QemuRegisterNinePCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU's patch defines this symbol
    // with the exact `QemuRegisterNinePCbFn` ABI; callers fail closed when absent.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_9P_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: Non-null `symbol` was resolved for
        // `qemu_plugin_register_9p_cb`, whose patched QEMU declaration
        // matches `QemuRegisterNinePCbFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterNinePCbFn>(symbol) })
    }
}

/// Resolves QEMU's shmem 9p callback registration export from the loaded process.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_9p_cb_symbol() -> Option<QemuRegisterNinePCbFn> {
    None
}

/// Resolves QEMU's standard vCPU-init callback registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_vcpu_init_cb_symbol() -> Option<QemuRegisterVcpuInitCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU 11.1.1 declares this name
    // with the exact `QemuRegisterVcpuInitCbFn` ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_VCPU_INIT_CB_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null address was resolved by the exact standard QEMU
        // API name whose declaration matches `QemuRegisterVcpuInitCbFn`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterVcpuInitCbFn>(symbol) })
    }
}

/// Resolves no vCPU-init registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_vcpu_init_cb_symbol() -> Option<QemuRegisterVcpuInitCbFn> {
    None
}

/// Resolves QEMU's Crucible all-idle/resume callback registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_vcpu_idle_resume_cb_symbol() -> Option<QemuRegisterVcpuIdleResumeCbFn>
{
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact callback ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_VCPU_IDLE_RESUME_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterVcpuIdleResumeCbFn>(symbol) })
    }
}

/// Resolves no all-idle/resume registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_vcpu_idle_resume_cb_symbol()
-> Option<QemuRegisterVcpuIdleResumeCbFn> {
    None
}

/// Resolves QEMU's exact drained-control-boundary callback registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_control_boundary_cb_symbol() -> Option<QemuRegisterControlBoundaryCbFn>
{
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact callback ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRegisterControlBoundaryCbFn>(symbol) })
    }
}

/// Resolves no control-boundary registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_control_boundary_cb_symbol()
-> Option<QemuRegisterControlBoundaryCbFn> {
    None
}

/// Resolves QEMU's optional lock-free control-boundary-needed predicate export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_control_boundary_needed_cb_symbol()
-> Option<QemuRegisterControlBoundaryNeededCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact callback ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_CONTROL_BOUNDARY_NEEDED_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe {
            std::mem::transmute::<*mut c_void, QemuRegisterControlBoundaryNeededCbFn>(symbol)
        })
    }
}

/// Resolves no control-boundary-needed registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_control_boundary_needed_cb_symbol()
-> Option<QemuRegisterControlBoundaryNeededCbFn> {
    None
}

/// Resolves QEMU's sim-loop shared-memory dispatch registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_sim_shmem_dispatch_cb_symbol()
-> Option<QemuRegisterSimShmemDispatchCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact callback ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_SIM_SHMEM_DISPATCH_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe {
            std::mem::transmute::<*mut c_void, QemuRegisterSimShmemDispatchCbFn>(symbol)
        })
    }
}

/// Resolves no sim-loop shmem registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_sim_shmem_dispatch_cb_symbol()
-> Option<QemuRegisterSimShmemDispatchCbFn> {
    None
}

/// Resolves QEMU's bounded-ceiling settlement registration export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_register_sim_shmem_settlement_cb_symbol()
-> Option<QemuRegisterSimShmemSettlementCbFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact callback ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REGISTER_SIM_SHMEM_SETTLEMENT_CB_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe {
            std::mem::transmute::<*mut c_void, QemuRegisterSimShmemSettlementCbFn>(symbol)
        })
    }
}

/// Resolves no sim-loop settlement registration export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_register_sim_shmem_settlement_cb_symbol()
-> Option<QemuRegisterSimShmemSettlementCbFn> {
    None
}

/// Resolves QEMU's synchronous incremental fingerprint digest capture export.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_capture_fingerprint_digests_symbol() -> Option<QemuCaptureFingerprintDigestsFn>
{
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name. The
    // Crucible patch declares this symbol with the exact capture ABI above.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_CRUCIBLE_CAPTURE_FINGERPRINT_DIGESTS_SYMBOL_C
                .as_ptr()
                .cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the exact patched API name establishes the function type.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuCaptureFingerprintDigestsFn>(symbol) })
    }
}

/// Resolves no fingerprint digest capture export outside Unix QEMU environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_capture_fingerprint_digests_symbol()
-> Option<QemuCaptureFingerprintDigestsFn> {
    None
}

/// Resolves QEMU's virtual-time ownership request from the loaded process.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_request_time_control_symbol() -> Option<QemuRequestTimeControlFn> {
    // SAFETY: `dlsym` receives a static NUL-terminated symbol name and returns
    // either null or a process symbol address. QEMU declares this symbol as a
    // no-argument function returning a borrowed opaque pointer.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_REQUEST_TIME_CONTROL_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the non-null symbol was resolved by its exact QEMU API name,
        // whose declaration is `const void *qemu_plugin_request_time_control(void)`.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuRequestTimeControlFn>(symbol) })
    }
}

/// Resolves no time-control request outside Unix QEMU plugin environments.
#[cfg(not(unix))]
#[must_use]
pub const fn resolve_qemu_request_time_control_symbol() -> Option<QemuRequestTimeControlFn> {
    None
}

/// Resolves QEMU's observable single-threaded round-robin mode proof.
#[cfg(unix)]
#[must_use]
pub fn resolve_qemu_single_threaded_rr_symbol() -> Option<QemuSingleThreadedRrFn> {
    // SAFETY: the symbol name is static and NUL-terminated. A non-null result
    // is invoked only with the required `int fn(void)` ABI.
    let symbol = unsafe {
        libc::dlsym(
            libc::RTLD_DEFAULT,
            QEMU_PLUGIN_SINGLE_THREADED_RR_SYMBOL_C.as_ptr().cast(),
        )
    };
    if symbol.is_null() {
        None
    } else {
        // SAFETY: the required export has the exact ABI above.
        Some(unsafe { std::mem::transmute::<*mut c_void, QemuSingleThreadedRrFn>(symbol) })
    }
}

#[cfg(not(unix))]
const fn resolve_qemu_single_threaded_rr_symbol() -> Option<QemuSingleThreadedRrFn> {
    None
}
