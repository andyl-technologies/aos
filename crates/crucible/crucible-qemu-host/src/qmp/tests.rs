//! Unit tests for the minimal typed QMP client.

// crucible-lint: allow panic-shortcut -- focused protocol fixtures use exact panic messages.
#![allow(clippy::expect_used)]

use std::io::Cursor;

use super::*;

#[derive(Debug)]
struct ScriptedStream {
    read: Cursor<Vec<u8>>,
    written: Vec<u8>,
    /// Reads and writes still to fail with EINTR before making progress.
    interruptions: usize,
}

impl ScriptedStream {
    fn new(lines: &[&str]) -> Self {
        let mut bytes = lines.join("\r\n").into_bytes();
        bytes.extend_from_slice(b"\r\n");
        Self {
            read: Cursor::new(bytes),
            written: Vec::new(),
            interruptions: 0,
        }
    }

    fn interrupted(lines: &[&str], interruptions: usize) -> Self {
        Self {
            interruptions,
            ..Self::new(lines)
        }
    }

    fn take_interruption(&mut self) -> io::Result<()> {
        if self.interruptions == 0 {
            return Ok(());
        }
        self.interruptions -= 1;
        Err(io::Error::from(ErrorKind::Interrupted))
    }
}

impl Read for ScriptedStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.take_interruption()?;
        self.read.read(buffer)
    }
}

impl Write for ScriptedStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.take_interruption()?;
        self.written.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl QmpTimeoutStream for ScriptedStream {
    fn set_qmp_read_timeout(&mut self, _timeout: Duration) -> io::Result<()> {
        Ok(())
    }

    fn set_qmp_write_timeout(&mut self, _timeout: Duration) -> io::Result<()> {
        Ok(())
    }
}

fn hot_fork_request() -> QmpHotForkRequest {
    QmpHotForkRequest::for_test(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

#[test]
fn command_response_rejects_excess_async_events() {
    let mut client = QmpClient::connect_with_policies(
        ScriptedStream::new(&[
            r#"{"QMP":{"version":{},"capabilities":[]}}"#,
            r#"{"return":{}}"#,
            r#"{"event":"STOP"}"#,
            r#"{"event":"RESUME"}"#,
            r#"{"return":{}}"#,
        ]),
        QmpJobPollPolicy::fast_test(1),
        QmpIoTimeoutPolicy {
            max_async_events_per_command: 1,
            ..QmpIoTimeoutPolicy::new(Duration::from_millis(7), Duration::from_millis(11))
        },
    )
    .expect("scripted QMP client should connect");

    assert!(matches!(
        client.quit(),
        Err(QmpError::AsyncEventLimitExceeded {
            command: QmpCommandKind::Quit,
            limit: 1,
        })
    ));
}

#[test]
fn interrupted_stream_calls_retry_within_the_operation_deadline() {
    // The first read, the capabilities write, and later calls each fail
    // once with EINTR, as a debugger attach or SIGSTOP/SIGCONT would.
    let mut client = QmpClient::connect_with_policies(
        ScriptedStream::interrupted(
            &[
                r#"{"QMP":{"version":{},"capabilities":[]}}"#,
                r#"{"return":{}}"#,
                r#"{"return":{}}"#,
            ],
            4,
        ),
        QmpJobPollPolicy::fast_test(1),
        QmpIoTimeoutPolicy::new(Duration::from_secs(5), Duration::from_secs(5)),
    )
    .expect("interrupted QMP greeting and capabilities should retry");

    client.quit().expect("interrupted QMP command should retry");
}

#[test]
fn greeting_rejects_an_oversized_partial_line() {
    assert!(matches!(
        QmpClient::connect_with_policies(
            ScriptedStream::new(&[r#"{"QMP":{"version":{},"capabilities":[]}}"#]),
            QmpJobPollPolicy::fast_test(1),
            QmpIoTimeoutPolicy {
                max_line_bytes: 8,
                ..QmpIoTimeoutPolicy::new(Duration::from_millis(7), Duration::from_millis(11))
            },
        ),
        Err(QmpError::LineTooLong {
            operation: "read QMP greeting",
            max_bytes: 8,
        })
    ));
}

fn hot_fork_response(qmp_generation: u64) -> String {
    json!({
        "return": {
            "schema-version": 3,
            "outcome": "forked",
            "parent-status": 0,
            "child-pid": 321,
            "template-generation": 1,
            "private-ring-generation": 2,
            "diagnostic-generation": 3,
            "qmp-generation": qmp_generation,
            "console-generation": 5,
            "monitor-generation": 6,
            "plugin-endpoint-generation": 7,
            "plugin-barrier-generation": 8,
            "rcu-barrier-generation": 9,
            "async-worker-barrier-generation": 10,
            "block-barrier-generation": 11,
            "parent-process-generation": 12,
            "child-process-generation": 13,
            "child-process-contract-generation": 14,
            "child-files-generation": 15,
        }
    })
    .to_string()
}

fn hot_fork_child_process_response(
    generation: u64,
    phase: &str,
    status: u8,
    retained: bool,
) -> String {
    json!({
        "return": {
            "schema-version": QMP_HOT_FORK_CHILD_PROCESS_SCHEMA_VERSION,
            "generation": generation,
            "child-pid": 321,
            "phase": phase,
            "status": status,
            "retained": retained,
        }
    })
    .to_string()
}

#[test]
fn launch_fdset_adoption_uses_the_typed_private_qmp_command() {
    for has_root_overlay in [false, true] {
        let command = QmpCommand::AdoptLaunchFdsets { has_root_overlay };
        assert_eq!(command.kind(), QmpCommandKind::AdoptLaunchFdsets);
        assert_eq!(
            command.request(),
            json!({
                "execute": "x-crucible-adopt-launch-fdsets",
                "arguments": { "root-overlay": has_root_overlay },
            })
        );
    }
}

#[test]
fn source_graph_query_bypasses_retained_template_admission() {
    let command = QmpCommand::HotForkSourceGraph {
        expected_qemu_pid: 451,
        expected_template_generation: 7,
    };

    assert_eq!(command.kind(), QmpCommandKind::HotForkSourceGraph);
    assert_eq!(
        command.request(),
        json!({
            "exec-oob": "crucible-hot-fork-source-graph",
            "arguments": {
                "expected-qemu-pid": 451,
                "expected-template-generation": 7,
                "maximum-nodes": hot_fork::QMP_HOT_FORK_SOURCE_GRAPH_MAX_NODES,
                "maximum-bytes": hot_fork::QMP_HOT_FORK_SOURCE_GRAPH_MAX_BYTES,
            },
        })
    );
}

#[test]
fn hot_fork_command_carries_every_exact_generation() {
    let request = hot_fork_request();
    let cgroup = QmpDescriptorName::new("target-cgroup").expect("valid cgroup name");
    let cgroup_procs =
        QmpDescriptorName::new("target-cgroup-procs").expect("valid cgroup.procs name");
    let cancellation =
        QmpDescriptorName::new("target-cancellation").expect("valid cancellation name");
    let identity = QmpHotForkChildProcessContractIdentity::new(11, 12, 14, 13, 4096)
        .expect("valid child process identity");

    assert_eq!(
        QmpCommand::HotFork { request }.request(),
        json!({
            "exec-oob": "crucible-hot-fork",
            "arguments": {
                "template-generation": 1,
                "private-ring-generation": 2,
                "diagnostic-generation": 3,
                "qmp-generation": 4,
                "console-generation": 5,
                "monitor-generation": 6,
                "plugin-endpoint-generation": 7,
                "plugin-barrier-generation": 8,
                "rcu-barrier-generation": 9,
                "async-worker-barrier-generation": 10,
                "block-barrier-generation": 11,
                "parent-process-generation": 12,
                "child-process-generation": 13,
                "child-process-contract-generation": 14,
                "child-files-generation": 15,
            },
        })
    );
    let vmstate_root = QmpHotForkChildFileRoot::node_name("vmstate").expect("bounded root");
    let vmstate_file = QmpHotForkChildFile::new(
        vmstate_root,
        QmpDescriptorName::new("crucible-hfork-file-v1-0000-000000000000002a")
            .expect("valid destination name"),
        21,
        42,
    )
    .expect("nonzero destination identity");
    assert_eq!(
        QmpCommand::HotForkChildFiles {
            action: HotForkChildFilesAction::Stage,
            files: Some(std::slice::from_ref(&vmstate_file)),
            maximum_bytes: Some(1 << 30),
            expected_generation: None,
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-files",
            "arguments": {
                "action": "stage",
                "files": [{
                    "node-name": "vmstate",
                    "fdname": "crucible-hfork-file-v1-0000-000000000000002a",
                    "expected-device": 21,
                    "expected-inode": 42,
                }],
                "maximum-bytes": 1_073_741_824_u64,
            },
        })
    );
    assert_eq!(
        QmpCommand::HotForkChildFiles {
            action: HotForkChildFilesAction::Release,
            files: None,
            maximum_bytes: None,
            expected_generation: Some(7),
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-files",
            "arguments": { "action": "release", "expected-generation": 7 },
        })
    );
    assert_eq!(
        QmpCommand::HotForkChildProcess {
            action: HotForkChildProcessAction::Query,
            generation: 12,
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-process",
            "arguments": {
                "action": "query",
                "schema-version": QMP_HOT_FORK_CHILD_PROCESS_SCHEMA_VERSION,
                "generation": 12,
            },
        })
    );
    assert_eq!(
        QmpCommand::HotForkChildProcessContract {
            action: HotForkChildProcessContractAction::Stage,
            cgroup_name: Some(&cgroup),
            cgroup_procs_name: Some(&cgroup_procs),
            cancellation_name: Some(&cancellation),
            identity: Some(identity),
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-process-contract",
            "arguments": {
                "action": "stage",
                "cgroup-fdname": "target-cgroup",
                "cgroup-procs-fdname": "target-cgroup-procs",
                "cancellation-fdname": "target-cancellation",
                "expected-cgroup-device": 11,
                "expected-cgroup-inode": 12,
                "expected-cgroup-procs-inode": 14,
                "expected-cancellation-eventfd-id": 13,
                "maximum-file-bytes": 4096,
            },
        })
    );
    let identity_without_cgroup =
        QmpHotForkChildProcessContractIdentity::new_without_cgroup(13, 4096)
            .expect("valid cgroup-less child process identity");
    assert_eq!(
        QmpCommand::HotForkChildProcessContract {
            action: HotForkChildProcessContractAction::Stage,
            cgroup_name: None,
            cgroup_procs_name: None,
            cancellation_name: Some(&cancellation),
            identity: Some(identity_without_cgroup),
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-process-contract",
            "arguments": {
                "action": "stage",
                "cancellation-fdname": "target-cancellation",
                "expected-cancellation-eventfd-id": 13,
                "maximum-file-bytes": 4096,
            },
        })
    );
    assert_eq!(
        QmpCommand::HotForkChildProcessContract {
            action: HotForkChildProcessContractAction::Query,
            cgroup_name: None,
            cgroup_procs_name: None,
            cancellation_name: None,
            identity: None,
        }
        .request(),
        json!({
            "exec-oob": "crucible-hot-fork-child-process-contract",
            "arguments": { "action": "query" },
        })
    );
}

#[test]
fn hot_fork_accepts_exact_result_and_poisons_ambiguous_mismatch() {
    let exact = hot_fork_response(4);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        &exact,
    ]))
    .expect("scripted QMP client should connect");
    let state = client
        .hot_fork(hot_fork_request())
        .expect("exact hot-fork response should succeed");
    assert_eq!(state.child_pid(), 321);
    assert_eq!(state.request(), hot_fork_request());

    let mismatch = hot_fork_response(99);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        &mismatch,
    ]))
    .expect("scripted QMP client should connect");
    assert!(matches!(
        client.hot_fork(hot_fork_request()),
        Err(QmpError::MalformedTypedResponse {
            command: QmpCommandKind::HotFork,
            ..
        })
    ));
    assert_eq!(
        client.hot_fork(hot_fork_request()),
        Err(QmpError::ConnectionPoisoned)
    );
}

#[test]
fn hot_fork_pre_fork_rejection_keeps_the_connection_usable() {
    let exact = hot_fork_response(4);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        r#"{"error":{"class":"GenericError","desc":"stale generation"}}"#,
        &exact,
    ]))
    .expect("scripted QMP client should connect");
    assert!(matches!(
        client.hot_fork(hot_fork_request()),
        Err(QmpError::Command {
            command: QmpCommandKind::HotFork,
            ..
        })
    ));
    assert_eq!(
        client
            .hot_fork(hot_fork_request())
            .expect("explicit pre-fork rejection should remain retryable")
            .child_pid(),
        321
    );
}

#[test]
fn hot_fork_child_status_is_exact_releasable_and_poisoned_on_mismatch() {
    let running = hot_fork_child_process_response(12, "running", 0, true);
    let released = hot_fork_child_process_response(12, "exited", 7, false);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        &running,
        &released,
    ]))
    .expect("scripted QMP client should connect");
    let observed = client
        .query_hot_fork_child_process(12)
        .expect("running child record should remain queryable");
    assert_eq!(observed.child_process_id(), 321);
    assert_eq!(observed.phase(), QmpHotForkChildProcessPhase::Running);
    assert!(observed.retained());
    let released = client
        .release_hot_fork_child_process(12)
        .expect("reaped child record should release exactly once");
    assert_eq!(released.phase(), QmpHotForkChildProcessPhase::Exited);
    assert_eq!(released.status(), 7);
    assert!(!released.retained());

    let running = hot_fork_child_process_response(12, "running", 0, true);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        r#"{"error":{"class":"GenericError","desc":"child is still running"}}"#,
        &running,
    ]))
    .expect("scripted QMP client should connect");
    assert!(matches!(
        client.release_hot_fork_child_process(12),
        Err(QmpError::Command {
            command: QmpCommandKind::HotForkChildProcess,
            ..
        })
    ));
    assert!(
        client
            .query_hot_fork_child_process(12)
            .expect("explicit running-child rejection should remain retryable")
            .retained()
    );

    let mismatched = hot_fork_child_process_response(13, "running", 0, true);
    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        &mismatched,
    ]))
    .expect("scripted QMP client should connect");
    assert!(matches!(
        client.query_hot_fork_child_process(12),
        Err(QmpError::MalformedTypedResponse {
            command: QmpCommandKind::HotForkChildProcess,
            ..
        })
    ));
    assert_eq!(
        client.query_hot_fork_child_process(12),
        Err(QmpError::ConnectionPoisoned)
    );
}

#[test]
fn hot_fork_child_process_contract_v4_supports_cgroup_less_and_rejects_mismatched_basis() {
    let cgroup = QmpDescriptorName::new("target-cgroup").expect("valid cgroup name");
    let cgroup_procs =
        QmpDescriptorName::new("target-cgroup-procs").expect("valid cgroup.procs name");
    let cancellation =
        QmpDescriptorName::new("target-cancellation").expect("valid cancellation name");
    let cgroup_names =
        QmpHotForkChildProcessContractNames::new(cgroup, cgroup_procs, cancellation.clone())
            .expect("valid cgroup names");
    let no_cgroup_names = QmpHotForkChildProcessContractNames::new_without_cgroup(cancellation);
    let cgroup_identity = QmpHotForkChildProcessContractIdentity::new(11, 12, 14, 13, 4096)
        .expect("valid cgroup identity");
    let no_cgroup_identity = QmpHotForkChildProcessContractIdentity::new_without_cgroup(13, 4096)
        .expect("valid cgroup-less identity");

    let staged_response = json!({
        "return": {
            "schema-version": 4,
            "generation": 14,
            "template-generation": 3,
            "staged": true,
            "consumed": false,
            "cancellation-fdname": "target-cancellation",
            "cgroup-device": 0,
            "cgroup-inode": 0,
            "cgroup-procs-inode": 0,
            "cancellation-eventfd-id": 13,
            "maximum-file-bytes": 4096,
            "cgroup-placement-bound": false,
        }
    })
    .to_string();
    let released_response = json!({
        "return": {
            "schema-version": 4,
            "generation": 14,
            "template-generation": 0,
            "staged": false,
            "consumed": false,
            "cgroup-device": 0,
            "cgroup-inode": 0,
            "cgroup-procs-inode": 0,
            "cancellation-eventfd-id": 0,
            "maximum-file-bytes": 0,
            "cgroup-placement-bound": false,
        }
    })
    .to_string();

    let mut client = QmpClient::connect(ScriptedStream::new(&[
        r#"{"QMP":{"version":{},"capabilities":[]}}"#,
        r#"{"return":{}}"#,
        &staged_response,
        &released_response,
    ]))
    .expect("scripted QMP client should connect");

    // Mismatched names/identity must fail closed before sending any QMP traffic.
    assert_eq!(
        client.stage_hot_fork_child_process_contract(&cgroup_names, no_cgroup_identity),
        Err(QmpError::InvalidHotForkChildProcessContract)
    );
    assert_eq!(
        client.stage_hot_fork_child_process_contract(&no_cgroup_names, cgroup_identity),
        Err(QmpError::InvalidHotForkChildProcessContract)
    );
    assert_eq!(
        client.release_hot_fork_child_process_contract(&cgroup_names, no_cgroup_identity),
        Err(QmpError::InvalidHotForkChildProcessContract)
    );
    assert_eq!(
        client.release_hot_fork_child_process_contract(&no_cgroup_names, cgroup_identity),
        Err(QmpError::InvalidHotForkChildProcessContract)
    );

    // Matching cgroup-less stage and release succeed without poisoning.
    let staged = client
        .stage_hot_fork_child_process_contract(&no_cgroup_names, no_cgroup_identity)
        .expect("cgroup-less stage should succeed");
    assert!(staged.staged());
    assert!(!staged.cgroup_placement_bound());
    assert!(staged.names_match(&no_cgroup_names));
    assert_eq!(staged.identity(), Some(no_cgroup_identity));

    let released = client
        .release_hot_fork_child_process_contract(&no_cgroup_names, no_cgroup_identity)
        .expect("cgroup-less release should succeed");
    assert!(!released.staged());
    assert!(!released.cgroup_placement_bound());
}

#[test]
fn qmp_client_config_defaults_and_overrides_apply_to_client() {
    let default = QmpClientConfig::default();
    assert_eq!(default.greeting_timeout, QMP_GREETING_TIMEOUT);
    assert_eq!(default.command_timeout, QMP_COMMAND_TIMEOUT);
    assert_eq!(default.job_query_limit, QMP_JOB_QUERY_LIMIT);
    assert_eq!(default.job_query_interval, QMP_JOB_QUERY_INTERVAL);
    assert_eq!(default.max_line_bytes, QMP_MAX_LINE_BYTES);
    assert_eq!(default.max_async_events, QMP_MAX_ASYNC_EVENTS_PER_COMMAND);

    assert!(matches!(
        default.with_command_timeout(Duration::ZERO).validate(),
        Err(QmpError::UnboundedTimeout { .. })
    ));
    assert!(matches!(
        default.with_max_line_bytes(0).validate(),
        Err(QmpError::InvalidBound { .. })
    ));
    assert!(matches!(
        default.with_job_query_limit(0).validate(),
        Err(QmpError::InvalidBound { .. })
    ));

    let tight = QmpClientConfig::from_timeout(Duration::from_secs(12))
        .with_max_line_bytes(16)
        .with_max_async_events(3)
        .with_job_query_limit(4)
        .with_job_query_interval(Duration::from_millis(10));
    let stream = ScriptedStream::new(&[r#"{"QMP":{"version":{},"capabilities":[]}}"#]);
    assert!(matches!(
        QmpClient::connect_with_config(stream, tight),
        Err(QmpError::LineTooLong { max_bytes: 16, .. })
    ));
}
