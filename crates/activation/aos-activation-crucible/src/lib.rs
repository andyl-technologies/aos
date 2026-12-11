//! Baseline Crucible instrumentation for the native AOS ability executor.
//!
//! This crate owns the optional AOS side of the ability executor's Crucible
//! guest integration. It
//! consumes the production executor's protected boundary-observer protocol and
//! translates validated observations into existing generic [`crucible_guest`]
//! lifecycle, event, coverage, and assertion markers. It introduces no choice,
//! measurement, campaign, QEMU, or shared-memory protocol.
//!
//! The package-owned adapter configuration is canonical JSON. Service readiness
//! is established by a second invocation that waits for the protected socket;
//! the adapter does not implement a service-manager notification protocol.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Action, Boundary as BoundaryName, BoundaryEvent};
use aos_core::Sha256Digest;
use aos_fs::{RegularReadOptions, read_regular};
use crucible_guest::{
    DoorbellTransport, GuestCommand, InstructionDoorbellTransport,
    WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION, WhiteboxMarkerDetail, emit_command,
};
use serde::{Deserialize, Serialize};

const CONFIG_SCHEMA: &str = "aos.ability-crucible-adapter/v1";
const EVENT_SCHEMA: &str = "aos.activation.boundary";
const ACK_SCHEMA: &str = "aos.activation.boundary-ack";
const EVENT_DIGEST_DOMAIN: &str = "aos.activation.boundary";
const FRAME_MAX_BYTES: usize = 16 * 1024;
const CONFIG_MAX_BYTES: usize = 4 * 1024;
const MAX_ACTIVE_MONITORS: usize = 1024;
const READY_WAIT_INTERVAL: Duration = Duration::from_millis(10);
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const REQUIRED_MARKER_KINDS: [&str; 4] = ["assertion", "coverage", "event", "lifecycle"];

/// Runs the baseline adapter with command-line arguments after the binary name.
///
/// Accepted forms are `--config PATH` and `--wait-ready SOCKET`.
///
/// # Errors
///
/// Returns an error when arguments, protected configuration, generic marker
/// compatibility, socket setup, event framing, or marker delivery fail.
pub fn run_from_args<I>(args: I) -> Result<()>
where
    I: IntoIterator<Item = OsString>,
{
    match parse_args(args)? {
        CommandMode::Serve(config_path) => {
            let config = AdapterConfig::load(&config_path)?;
            let transport = InstructionDoorbellTransport::native()
                .context("selecting the Crucible guest doorbell transport")?;
            let emitter = DoorbellEmitter { transport };

            Adapter::new(config, emitter).serve()
        }
        CommandMode::WaitReady(socket) => wait_until_ready(&socket),
    }
}

#[derive(Debug, Eq, PartialEq)]
enum CommandMode {
    Serve(PathBuf),
    WaitReady(PathBuf),
}

fn parse_args<I>(args: I) -> Result<CommandMode>
where
    I: IntoIterator<Item = OsString>,
{
    let words = args.into_iter().collect::<Vec<_>>();
    match words.as_slice() {
        [flag, path] if flag == "--config" => Ok(CommandMode::Serve(PathBuf::from(path))),
        [flag, path] if flag == "--wait-ready" => Ok(CommandMode::WaitReady(PathBuf::from(path))),
        _ => bail!("usage: aos-ability-crucible (--config PATH | --wait-ready SOCKET)"),
    }
}

fn wait_until_ready(socket: &Path) -> Result<()> {
    wait_until_ready_with_timeout(socket, READY_WAIT_TIMEOUT)
}

#[allow(clippy::disallowed_methods)] // Host-side socket readiness deadline, never enters Crucible state.
fn wait_until_ready_with_timeout(socket: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("readiness wait timeout overflow")?;

    loop {
        match UnixStream::connect(socket) {
            Ok(_) => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::Interrupted
                ) =>
            {
                let now = Instant::now();
                if now >= deadline {
                    bail!(
                        "timed out waiting for adapter socket {}: {error}",
                        socket.display()
                    );
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(READY_WAIT_INTERVAL.min(remaining));
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("connecting to adapter socket {}", socket.display()));
            }
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AdapterConfig {
    schema: String,
    socket: PathBuf,
    required_instruction_abi: u16,
    required_marker_kinds: Vec<String>,
}

impl AdapterConfig {
    fn load(path: &Path) -> Result<Self> {
        let bytes = read_regular(path, RegularReadOptions::follow(CONFIG_MAX_BYTES))
            .with_context(|| format!("reading adapter configuration {}", path.display()))?;
        let config: Self =
            aos_core::json::from_slice(&bytes, "ability Crucible adapter configuration")
                .context("decoding adapter configuration")?;
        ensure!(
            aos_core::json::to_vec(&config)? == bytes,
            "adapter configuration is not canonical"
        );
        config.validate()?;

        Ok(config)
    }

    fn validate(&self) -> Result<()> {
        ensure!(self.schema == CONFIG_SCHEMA, "unsupported adapter schema");
        ensure!(
            self.required_instruction_abi == WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION,
            "required Crucible guest instruction ABI is unavailable"
        );
        ensure!(
            self.required_marker_kinds == REQUIRED_MARKER_KINDS.map(str::to_owned),
            "required Crucible baseline marker declarations are unavailable"
        );
        let socket_text = self
            .socket
            .to_str()
            .context("adapter socket path is not UTF-8")?;
        ensure!(
            is_canonical_absolute(socket_text),
            "adapter socket path is not canonical"
        );
        Ok(())
    }
}

fn is_canonical_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path != "/"
        && !path.ends_with('/')
        && !path.contains("//")
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

trait MarkerEmitter {
    fn emit(&mut self, command: &GuestCommand) -> Result<()>;
}

struct DoorbellEmitter<Transport> {
    transport: Transport,
}

impl<Transport> MarkerEmitter for DoorbellEmitter<Transport>
where
    Transport: DoorbellTransport,
{
    fn emit(&mut self, command: &GuestCommand) -> Result<()> {
        emit_command(command, &mut self.transport)
            .context("emitting a generic Crucible guest marker")?;
        Ok(())
    }
}

struct Adapter<Emitter> {
    config: AdapterConfig,
    emitter: Emitter,
    monitors: BTreeMap<MonitorKey, MonitorState>,
}

impl<Emitter> Adapter<Emitter>
where
    Emitter: MarkerEmitter,
{
    fn new(config: AdapterConfig, emitter: Emitter) -> Self {
        Self {
            config,
            emitter,
            monitors: BTreeMap::new(),
        }
    }

    fn serve(mut self) -> Result<()> {
        ensure!(
            !self.config.socket.exists(),
            "adapter socket already exists at {}",
            self.config.socket.display()
        );
        let listener = UnixListener::bind(&self.config.socket)
            .with_context(|| format!("binding adapter socket {}", self.config.socket.display()))?;
        fs::set_permissions(&self.config.socket, fs::Permissions::from_mode(0o600))
            .context("protecting adapter socket")?;

        // Setup is declared only after config compatibility and the protected
        // listener both exist. Marker delivery itself proves the baseline path.
        self.announce_ready()?;

        loop {
            let (mut stream, _) = listener.accept().context("accepting executor observer")?;
            validate_peer(&stream)?;
            self.serve_connection(&mut stream)?;
        }
    }

    fn announce_ready(&mut self) -> Result<()> {
        self.emitter.emit(&GuestCommand::setup_complete())
    }

    fn serve_connection(&mut self, stream: &mut UnixStream) -> Result<()> {
        while let Some(bytes) = read_frame(stream)? {
            let event: BoundaryEvent =
                aos_core::json::from_slice(&bytes, "ability execution boundary event")
                    .context("decoding executor boundary event")?;
            ensure!(
                aos_core::json::to_vec(&event)? == bytes,
                "executor boundary event is not canonical"
            );

            self.process_event(&event)?;
            let acknowledgement = BoundaryAcknowledgement {
                action: "continue",
                event_digest: Sha256Digest::separated(EVENT_DIGEST_DOMAIN, &bytes),
                schema: ACK_SCHEMA,
            };
            let acknowledgement = aos_core::json::to_vec(&acknowledgement)?;
            write_frame(stream, &acknowledgement)?;
        }

        Ok(())
    }

    fn process_event(&mut self, event: &BoundaryEvent) -> Result<()> {
        event.validate()?;
        let transition = event.boundary.transition();
        let key = event.monitor_key()?;
        let prior = self.monitors.get(&key).copied();
        let observed = self.monitors.get(&MonitorKey {
            observation: true,
            ..key.clone()
        }) == Some(&MonitorState::Terminal);
        // Recovery announces the same durable intent again. A current observed
        // result may become durable without another handler dispatch.
        let ordered = event.boundary == BoundaryName::IntentDurable
            || (event.boundary == BoundaryName::OutcomeDurable
                && observed
                && prior == Some(MonitorState::Intent))
            || prior == transition.expected
            || prior == Some(transition.next)
            || (key.observation && transition.expected.is_none());
        let details = event.marker_details()?;
        let order_assertion = GuestCommand::always(
            "aos.execution-boundary.ordered",
            "executor boundary follows intent, return, durable outcome order",
            ordered,
        )
        .with_assertion_details(details.clone())
        .context("attaching exact execution-boundary assertion details")?;
        self.emitter.emit(&order_assertion)?;
        ensure!(ordered, "executor boundary order is invalid");

        self.emitter.emit(&GuestCommand::event(
            "aos.ability.execution-boundary",
            details,
        ))?;
        self.emitter.emit(&GuestCommand::coverage(format!(
            "aos.ability.boundary.{}",
            event.boundary.as_str()
        )))?;
        self.emitter.emit(&GuestCommand::reachable(
            format!("aos.ability.boundary.{}", event.boundary.as_str()),
            "production executor reached the declared durable boundary",
        ))?;

        if !self.monitors.contains_key(&key) && self.monitors.len() >= MAX_ACTIVE_MONITORS {
            let completed = self
                .monitors
                .iter()
                .find(|(_, state)| state.is_terminal())
                .map(|(key, _)| key.clone());
            if let Some(completed) = completed {
                self.monitors.remove(&completed);
            }
        }
        ensure!(
            self.monitors.contains_key(&key) || self.monitors.len() < MAX_ACTIVE_MONITORS,
            "active boundary monitor limit exceeded"
        );
        self.monitors.insert(key, transition.next);

        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn validate_peer(stream: &UnixStream) -> Result<()> {
    let credentials = rustix::net::sockopt::socket_peercred(stream)
        .context("reading executor observer peer credentials")?;
    ensure!(
        credentials.uid.as_raw() == 0,
        "executor observer peer is not UID 0"
    );
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn validate_peer(_stream: &UnixStream) -> Result<()> {
    bail!("ability Crucible adapter requires peer credentials")
}

trait EventDetails {
    fn validate(&self) -> Result<()>;
    fn monitor_key(&self) -> Result<MonitorKey>;
    fn marker_details(&self) -> Result<Vec<WhiteboxMarkerDetail>>;
}

impl EventDetails for BoundaryEvent {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema == EVENT_SCHEMA,
            "unsupported boundary event schema"
        );
        ensure!(
            !self.transaction.is_empty() && !self.effect.is_empty() && !self.revision.is_empty(),
            "boundary event identities must be present"
        );
        Ok(())
    }

    fn monitor_key(&self) -> Result<MonitorKey> {
        Ok(MonitorKey {
            transaction: self.transaction.clone(),
            effect: self.effect.clone(),
            revision: self.revision.clone(),
            action: match self.action {
                Action::Apply => "apply",
                Action::Remove => "remove",
            },
            journal_sequence: self.journal_sequence,
            observation: matches!(
                self.boundary,
                BoundaryName::ObservationStarted | BoundaryName::ObservationReturned
            ),
        })
    }

    fn marker_details(&self) -> Result<Vec<WhiteboxMarkerDetail>> {
        let bytes = aos_core::json::to_vec(self)?;
        Ok(vec![
            WhiteboxMarkerDetail::new("transaction", &self.transaction),
            WhiteboxMarkerDetail::new("effect", &self.effect),
            WhiteboxMarkerDetail::new("revision", &self.revision),
            WhiteboxMarkerDetail::new(
                "action",
                match self.action {
                    Action::Apply => "apply",
                    Action::Remove => "remove",
                },
            ),
            WhiteboxMarkerDetail::new("journal_sequence", self.journal_sequence.to_string()),
            WhiteboxMarkerDetail::new("boundary", self.boundary.as_str()),
            WhiteboxMarkerDetail::new(
                "event_digest",
                Sha256Digest::separated(EVENT_DIGEST_DOMAIN, &bytes).to_string(),
            ),
        ])
    }
}

trait BoundaryDetails {
    fn as_str(&self) -> &'static str;
    fn transition(self) -> MonitorTransition;
}

impl BoundaryDetails for BoundaryName {
    fn as_str(&self) -> &'static str {
        match self {
            Self::IntentDurable => "intent-durable",
            Self::DispatchStarted => "dispatch-started",
            Self::DispatchReturned => "dispatch-returned",
            Self::OutcomeDurable => "outcome-durable",
            Self::ObservationStarted => "observation-started",
            Self::ObservationReturned => "observation-returned",
        }
    }

    fn transition(self) -> MonitorTransition {
        match self {
            Self::IntentDurable | Self::ObservationStarted => MonitorTransition {
                expected: None,
                next: MonitorState::Intent,
            },
            Self::DispatchStarted => MonitorTransition {
                expected: Some(MonitorState::Intent),
                next: MonitorState::Dispatching,
            },
            Self::DispatchReturned => MonitorTransition {
                expected: Some(MonitorState::Dispatching),
                next: MonitorState::Returned,
            },
            Self::OutcomeDurable => MonitorTransition {
                expected: Some(MonitorState::Returned),
                next: MonitorState::Terminal,
            },
            Self::ObservationReturned => MonitorTransition {
                expected: Some(MonitorState::Intent),
                next: MonitorState::Terminal,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct MonitorKey {
    transaction: String,
    effect: String,
    revision: String,
    action: &'static str,
    journal_sequence: u64,
    observation: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MonitorState {
    Intent,
    Dispatching,
    Returned,
    Terminal,
}

impl MonitorState {
    const fn is_terminal(self) -> bool {
        matches!(self, Self::Terminal)
    }
}

struct MonitorTransition {
    expected: Option<MonitorState>,
    next: MonitorState,
}

#[derive(Serialize)]
struct BoundaryAcknowledgement {
    action: &'static str,
    event_digest: Sha256Digest,
    schema: &'static str,
}

fn read_frame(stream: &mut UnixStream) -> Result<Option<Vec<u8>>> {
    read_frame_from(stream)
}

fn read_frame_from<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut encoded_length = [0_u8; 4];
    let first = loop {
        match reader.read(&mut encoded_length[..1]) {
            Ok(count) => break count,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("reading executor frame length"),
        }
    };
    if first == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut encoded_length[1..])
        .context("reading complete executor frame length")?;
    let length = usize::try_from(u32::from_be_bytes(encoded_length))
        .context("decoding executor frame length")?;
    ensure!(
        length <= FRAME_MAX_BYTES,
        "executor frame exceeds its byte limit"
    );
    let mut bytes = vec![0_u8; length];
    reader
        .read_exact(&mut bytes)
        .context("reading executor frame payload")?;
    Ok(Some(bytes))
}

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    let length = u32::try_from(bytes.len()).context("encoding acknowledgement frame length")?;
    stream
        .write_all(&length.to_be_bytes())
        .context("writing acknowledgement frame length")?;
    stream
        .write_all(bytes)
        .context("writing acknowledgement frame payload")
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use aos_core::Sha256Digest;
    use crucible_guest::{WhiteboxAssertionMarkerFlavor, WhiteboxMarkerPayload};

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
            ReadyPoint, RecordedAssertionLog, ReproductionArtifact, ScenarioDefForm, Schedule,
            Seed, VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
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
        let mapped = observable_event_from_whitebox_marker_payload(
            Icount { retired: 7 },
            node,
            false_assertion,
        )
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
        let replayed =
            AssertionViolationArtifactReplay::from_artifact(&artifact, recorded.clone())?;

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
}
