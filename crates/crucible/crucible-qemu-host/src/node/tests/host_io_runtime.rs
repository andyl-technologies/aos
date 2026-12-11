//! Live host-I/O fixtures for node ownership tests.

use super::*;

pub(crate) fn scripted_node_with_live_host_runtime(
    host_io_runtime: crate::supervision::QemuLiveHostIoRuntime,
) -> Result<QemuNode, Box<dyn Error>> {
    let log = shared_log();
    let child = Command::new("sleep").arg("60").spawn()?;
    let channels = QemuNodeChannels::new(
        ScriptedPluginControl {
            log: Arc::clone(&log),
            fail_quit: false,
        },
        ScriptedShmemHotPath {
            log: Arc::clone(&log),
            fail_advance: false,
            network_outputs: None,
            staged_inbound_delivery: None,
            preemption_mailbox: ScriptedPreemptionMailbox::new(true),
            coverage_enabled: false,
            quantum_coverage: Arc::new(Mutex::new(VecDeque::new())),
            teardown_coverage: Arc::new(Mutex::new(Vec::new())),
            fault_commands: Arc::new(Mutex::new(Vec::new())),
            stale_fault_results: Arc::new(Mutex::new(VecDeque::new())),
            fault_events: Arc::new(Mutex::new(VecDeque::new())),
            fingerprint_retry_countdown: Arc::new(Mutex::new(0)),
            hot_fork_setup_identity: None,
            hot_fork_ring_image: None,
        },
        ScriptedQmpMachineControl {
            log,
            track_process_endpoint_retirement: false,
            fail_stop: false,
            fail_snapshot: false,
            timeout_snapshot: false,
            plugin_resources: None,
            plugin_barriers: None,
            last_plugin_barrier: Arc::new(Mutex::new(None)),
            private_ring_state: Arc::new(Mutex::new(None)),
            diagnostic_state: Arc::new(Mutex::new(None)),
            child_qmp_state: Arc::new(Mutex::new(None)),
            child_console_state: Arc::new(Mutex::new(None)),
            process_contract_state: Arc::new(Mutex::new(None)),
            child_files_state: Arc::new(Mutex::new(None)),
            fail_descriptor_install: false,
            fail_descriptor_close: false,
            fail_endpoint_install: false,
            mismatch_endpoint_disposition: false,
            request_basis_mismatch_after_queries: None,
            serve_child_qmp: false,
            fail_child_resume: false,
            template_query_count: Arc::new(Mutex::new(0)),
            hot_fork_aborted: Arc::new(Mutex::new(false)),
            hot_fork_script: HotForkScript::Rejected,
        },
    );
    Ok(QemuNode::new(
        QemuNodeChild::new(child),
        channels,
        node_shutdown_policy(),
        QemuAsyncDriverPolicy::fast_test(),
        QemuCrashDetector::new("vm-a"),
        host_io_runtime,
        2,
    ))
}
