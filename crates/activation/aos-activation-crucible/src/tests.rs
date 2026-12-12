//! Unit tests for the baseline Crucible ability executor adapter.

use std::io::Read;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;

use aos_activation::activation::Action;
use aos_core::Sha256Digest;
use crucible_guest::{
    WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION, WhiteboxAssertionMarkerFlavor, WhiteboxMarkerPayload,
};

use super::config::{CONFIG_MAX_BYTES, CONFIG_SCHEMA, REQUIRED_MARKER_KINDS};
use super::protocol::{EVENT_SCHEMA, read_frame_from};
use super::*;

#[derive(Default)]
struct CapturingEmitter {
    commands: Vec<GuestCommand>,
}

struct FailingEmitter;

impl MarkerEmitter for FailingEmitter {
    fn emit(&mut self, _command: &GuestCommand) -> Result<()> {
        bail!("marker protocol unavailable")
    }
}

impl MarkerEmitter for CapturingEmitter {
    fn emit(&mut self, command: &GuestCommand) -> Result<()> {
        self.commands.push(command.clone());
        Ok(())
    }
}

fn config(socket: PathBuf) -> AdapterConfig {
    AdapterConfig {
        schema: CONFIG_SCHEMA.to_owned(),
        socket,
        required_instruction_abi: WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
        required_marker_kinds: REQUIRED_MARKER_KINDS.map(str::to_owned).to_vec(),
    }
}

fn event(boundary: BoundaryName) -> BoundaryEvent {
    BoundaryEvent {
        schema: EVENT_SCHEMA.to_owned(),
        transaction: "transaction".into(),
        effect: "publication.publish.example".into(),
        revision: "sha256:exact-revision".into(),
        action: Action::Apply,
        journal_sequence: 1,
        boundary,
    }
}

#[test]
fn configuration_path_is_explicit() {
    assert!(parse_args(Vec::<OsString>::new()).is_err());
    assert_eq!(
        parse_args([
            OsString::from("--config"),
            OsString::from("/run/aos/config.json")
        ])
        .unwrap(),
        CommandMode::Serve(PathBuf::from("/run/aos/config.json"))
    );
    assert_eq!(
        parse_args([
            OsString::from("--wait-ready"),
            OsString::from("/run/aos/controller.sock"),
        ])
        .unwrap(),
        CommandMode::WaitReady(PathBuf::from("/run/aos/controller.sock"))
    );
}

#[test]
fn readiness_waits_for_the_package_socket_without_manager_protocols() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("controller.sock");
    let server_socket = socket.clone();
    let server = thread::spawn(move || -> std::io::Result<()> {
        thread::sleep(Duration::from_millis(30));
        let listener = UnixListener::bind(server_socket)?;
        listener.accept()?;
        Ok(())
    });

    wait_until_ready(&socket)?;
    server
        .join()
        .map_err(|_| anyhow::anyhow!("readiness test server panicked"))??;
    Ok(())
}

#[test]
fn bind_protected_listener_publishes_mode_0600_atomically_without_overwrite() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let socket = directory.path().join("controller.sock");

    let listener = bind_protected_listener(&socket)?;
    let mode = fs::symlink_metadata(&socket)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // No staging directories remain after atomic publication.
    let entries = fs::read_dir(directory.path())?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(entries, vec![OsString::from("controller.sock")]);

    // Connecting to the published path reaches the bound listener.
    let connect_path = socket.clone();
    let client = thread::spawn(move || UnixStream::connect(connect_path));
    let _accepted = listener.accept()?;
    let _stream = client
        .join()
        .map_err(|_| anyhow::anyhow!("client thread panicked"))??;

    // Attempting to bind over an existing socket fails closed without clobbering it.
    let err = bind_protected_listener(&socket).unwrap_err();
    assert!(err.to_string().contains("already exists"));
    assert_eq!(
        fs::symlink_metadata(&socket)?.permissions().mode() & 0o777,
        0o600
    );
    Ok(())
}

#[test]
fn serve_connection_times_out_on_hung_peer() -> Result<()> {
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        CapturingEmitter::default(),
    );
    let (_client, mut server) = UnixStream::pair()?;
    let start = Instant::now();
    let err = adapter
        .serve_connection_with_timeout(&mut server, Duration::from_millis(50))
        .unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "expected hung peer to time out promptly, got {err:#}"
    );
    Ok(())
}

#[test]
fn required_baseline_declarations_fail_closed() {
    let mut missing = config(PathBuf::from("/run/aos-instrumentation/controller.sock"));
    missing.required_marker_kinds.pop();
    assert!(missing.validate().is_err());

    let mut future = config(PathBuf::from("/run/aos-instrumentation/controller.sock"));
    future.required_instruction_abi += 1;
    assert!(future.validate().is_err());
}

#[test]
fn valid_boundary_chain_emits_generic_assertions_events_and_coverage() -> Result<()> {
    let emitter = CapturingEmitter::default();
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        emitter,
    );
    adapter.process_event(&event(BoundaryName::IntentDurable))?;
    adapter.process_event(&event(BoundaryName::DispatchStarted))?;
    adapter.process_event(&event(BoundaryName::DispatchReturned))?;
    adapter.process_event(&event(BoundaryName::OutcomeDurable))?;

    assert_eq!(adapter.emitter.commands.len(), 16);
    assert!(adapter.monitors.values().all(|state| state.is_terminal()));
    assert!(adapter.emitter.commands.iter().any(|command| matches!(
        command.payload(),
        WhiteboxMarkerPayload::Assertion(assertion)
            if assertion.flavor == WhiteboxAssertionMarkerFlavor::Always
                && assertion.condition
    )));
    assert!(
        adapter
            .emitter
            .commands
            .iter()
            .any(|command| matches!(command.payload(), WhiteboxMarkerPayload::Event(_)))
    );
    assert!(
        adapter
            .emitter
            .commands
            .iter()
            .any(|command| matches!(command.payload(), WhiteboxMarkerPayload::Coverage(_)))
    );
    Ok(())
}

#[test]
fn recovered_current_result_completes_without_another_dispatch() -> Result<()> {
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        CapturingEmitter::default(),
    );
    for boundary in [
        BoundaryName::IntentDurable,
        BoundaryName::DispatchStarted,
        BoundaryName::DispatchReturned,
        BoundaryName::IntentDurable,
        BoundaryName::ObservationStarted,
        BoundaryName::ObservationReturned,
        BoundaryName::OutcomeDurable,
    ] {
        adapter.process_event(&event(boundary))?;
    }
    assert!(adapter.monitors.values().all(|state| state.is_terminal()));
    Ok(())
}

#[test]
fn returned_without_intent_emits_false_assertion_and_withholds_progress() {
    let emitter = CapturingEmitter::default();
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        emitter,
    );
    assert!(
        adapter
            .process_event(&event(BoundaryName::DispatchReturned))
            .is_err()
    );
    assert_eq!(adapter.emitter.commands.len(), 1);
    assert!(matches!(
        adapter.emitter.commands[0].payload(),
        WhiteboxMarkerPayload::Assertion(assertion)
            if assertion.flavor == WhiteboxAssertionMarkerFlavor::Always
                && !assertion.condition
    ));
}

#[test]
fn canonical_event_receives_digest_bound_ack_after_marker_delivery() -> Result<()> {
    let emitter = CapturingEmitter::default();
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        emitter,
    );
    let (mut client, mut server) = UnixStream::pair()?;
    let event_bytes = aos_core::json::to_vec(&event(BoundaryName::IntentDurable))?;
    write_frame(&mut client, &event_bytes)?;
    client.shutdown(std::net::Shutdown::Write)?;

    adapter.serve_connection(&mut server)?;
    let ack = read_frame(&mut client)?.context("missing acknowledgement")?;
    let expected = BoundaryAcknowledgement {
        action: "continue",
        event_digest: Sha256Digest::separated(EVENT_DIGEST_DOMAIN, &event_bytes),
        schema: ACK_SCHEMA,
    };
    assert_eq!(ack, aos_core::json::to_vec(&expected)?);
    assert_eq!(adapter.emitter.commands.len(), 4);
    Ok(())
}

#[test]
fn emitted_violation_reaches_host_verdict_and_reproduces() -> Result<()> {
    use crucible_engine::{
        AssertionViolationArtifactReplay, Icount, NodeId, NodeTemplate, Plan, Properties,
        ReadyPoint, RecordedAssertionLog, ReproductionArtifact, ScenarioDefForm, Schedule, Seed,
        VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
        check_assertion_violation_reproduction, observable_event_from_whitebox_marker_payload,
    };

    let emitter = CapturingEmitter::default();
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        emitter,
    );
    assert!(
        adapter
            .process_event(&event(BoundaryName::DispatchReturned))
            .is_err()
    );
    let false_assertion = adapter.emitter.commands[0].payload();

    let node = NodeId {
        name: "aos-guest".to_owned(),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: node.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 1 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])?;
    let mapped =
        observable_event_from_whitebox_marker_payload(Icount { retired: 7 }, node, false_assertion)
            .context("adapter assertion did not map into a host observation")?;
    let entries = vec![
        crucible_engine::test_support::condition_observation_entry_for_test(0, &mapped),
        crucible_engine::test_support::condition_boundary_entry_for_test(
            1,
            VirtualTime { ticks: 7 },
            crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
        ),
    ];
    let recorded = RecordedAssertionLog::from_segments(vec![entries])?;
    let scenario = ScenarioDefForm::from_components(
        &world,
        &Plan::empty(),
        &Properties::empty(),
        Seed::from_u64(22),
    )?;
    let artifact = ReproductionArtifact::capture(&scenario, &Schedule::empty())?;
    let replayed = AssertionViolationArtifactReplay::from_artifact(&artifact, recorded.clone())?;

    let report = check_assertion_violation_reproduction(&artifact, &recorded, &replayed)?;
    assert_eq!(report.expected, report.reproduced);
    assert_eq!(report.reproduced.violations().len(), 1);
    assert_eq!(
        report.reproduced.violations()[0].assertion.name,
        "aos.execution-boundary.ordered"
    );
    assert_eq!(report.replay.artifact, artifact.id());
    Ok(())
}

#[test]
fn marker_transport_failure_prevents_readiness() {
    let mut adapter = Adapter::new(
        config(PathBuf::from("/run/aos-instrumentation/controller.sock")),
        FailingEmitter,
    );

    assert!(adapter.announce_ready().is_err());
}

#[test]
fn config_load_allows_symlinks_and_rejects_fifos_and_oversized_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let canonical = aos_core::json::to_vec(&config(PathBuf::from(
        "/run/aos-instrumentation/controller.sock",
    )))?;

    let real_path = dir.path().join("adapter.json");
    let link_path = dir.path().join("adapter-link.json");
    fs::write(&real_path, &canonical)?;
    std::os::unix::fs::symlink(&real_path, &link_path)?;
    let loaded = AdapterConfig::load(&link_path)?;
    assert_eq!(
        loaded.socket,
        PathBuf::from("/run/aos-instrumentation/controller.sock")
    );

    let oversized_path = dir.path().join("oversized.json");
    fs::write(&oversized_path, vec![b' '; CONFIG_MAX_BYTES + 1])?;
    assert!(AdapterConfig::load(&oversized_path).is_err());

    let fifo_path = dir.path().join("config.fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo_path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )?;
    assert!(AdapterConfig::load(&fifo_path).is_err());
    Ok(())
}

#[test]
fn readiness_wait_bounds_missing_socket_and_fails_fast_on_permanent_error() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("never-created.sock");
    let err = wait_until_ready_with_timeout(&missing, Duration::from_millis(30)).unwrap_err();
    assert!(err.to_string().contains("timed out waiting"));

    // Connecting through a non-directory path component fails immediately
    // with ENOTDIR (a permanent error), without waiting for the timeout.
    let regular = dir.path().join("not-a-dir");
    fs::write(&regular, b"x")?;
    let invalid_socket = regular.join("controller.sock");
    let start = Instant::now();
    let perm_err =
        wait_until_ready_with_timeout(&invalid_socket, Duration::from_secs(5)).unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "expected immediate failure on permanent error, got {perm_err:#}"
    );
    Ok(())
}

#[test]
fn read_frame_retries_interrupted_initial_probe() -> Result<()> {
    struct InterruptedOnceReader {
        interrupted: bool,
        payload: Vec<u8>,
        offset: usize,
    }

    impl Read for InterruptedOnceReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(std::io::Error::new(
                    ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            let remaining = &self.payload[self.offset..];
            let count = buf.len().min(remaining.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.offset += count;
            Ok(count)
        }
    }

    let body = b"hello";
    let mut framed = (body.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(body);
    let mut reader = InterruptedOnceReader {
        interrupted: false,
        payload: framed,
        offset: 0,
    };
    let frame = read_frame_from(&mut reader)?.context("expected frame after EINTR")?;
    assert_eq!(frame, body);
    assert!(reader.interrupted);
    Ok(())
}
