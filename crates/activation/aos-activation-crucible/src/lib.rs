//! Baseline Crucible instrumentation for the native AOS ability executor.
//!
//! This crate owns the optional AOS side of the ability executor's Crucible
//! guest integration. It consumes the production executor's protected
//! boundary-observer protocol and translates validated observations into
//! existing generic [`crucible_guest`] lifecycle, event, coverage, and
//! assertion markers. It introduces no choice, measurement, campaign, QEMU, or
//! shared-memory protocol.
//!
//! The package-owned adapter configuration is canonical JSON. Service readiness
//! is established by a second invocation that waits for the protected socket;
//! the adapter does not implement a service-manager notification protocol.
//!
//! # Modules
//!
//! - `config`: CLI argument parsing and canonical JSON configuration loading.
//! - `protocol`: length-prefixed framing, boundary transitions, and marker details.

#![forbid(unsafe_code)]

mod config;
mod protocol;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Boundary as BoundaryName, BoundaryEvent};
use aos_core::Sha256Digest;
use crucible_guest::{DoorbellTransport, GuestCommand, InstructionDoorbellTransport, emit_command};
use rustix::fs::{CWD, Mode, RenameFlags, mkdir, renameat_with};

use config::{AdapterConfig, CommandMode, parse_args};
use protocol::{
    ACK_SCHEMA, BoundaryAcknowledgement, BoundaryDetails as _, EVENT_DIGEST_DOMAIN,
    EventDetails as _, MonitorKey, MonitorState, read_frame, write_frame,
};

const MAX_ACTIVE_MONITORS: usize = 1024;
const MAX_STAGE_DIR_ATTEMPTS: usize = 1024;
const READY_WAIT_INTERVAL: Duration = Duration::from_millis(10);
const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Removes a private socket-staging directory and any unpublished socket on drop.
struct StageDirGuard {
    dir: PathBuf,
    staged_socket: PathBuf,
}

impl Drop for StageDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.staged_socket);
        let _ = fs::remove_dir(&self.dir);
    }
}

/// Binds a Unix listener at `socket` with mode `0o600` before it becomes visible.
///
/// The socket is bound inside a freshly created `0o700` staging directory,
/// restricted to `0o600`, and published atomically with `RENAME_NOREPLACE` so
/// neither a post-`bind` permission window nor an `exists` TOCTOU race exists.
fn bind_protected_listener(socket: &Path) -> Result<UnixListener> {
    static NEXT_STAGE_ID: AtomicU64 = AtomicU64::new(0);

    let parent = socket
        .parent()
        .context("adapter socket path has no parent directory")?;
    let pid = std::process::id();
    let mut stage_dir = None;
    for _ in 0..MAX_STAGE_DIR_ATTEMPTS {
        let seq = NEXT_STAGE_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".s-{pid}-{seq}"));
        match mkdir(&candidate, Mode::RWXU) {
            Ok(()) => {
                stage_dir = Some(candidate);
                break;
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "creating private socket staging directory {}",
                        candidate.display()
                    )
                });
            }
        }
    }
    let stage_dir = stage_dir.context("exhausted private socket staging directory names")?;
    let staged_socket = stage_dir.join("s");
    let _guard = StageDirGuard {
        dir: stage_dir,
        staged_socket: staged_socket.clone(),
    };

    let listener = UnixListener::bind(&staged_socket)
        .with_context(|| format!("binding staged adapter socket {}", staged_socket.display()))?;
    fs::set_permissions(&staged_socket, fs::Permissions::from_mode(0o600))
        .context("protecting adapter socket")?;
    renameat_with(CWD, &staged_socket, CWD, socket, RenameFlags::NOREPLACE).map_err(|error| {
        if error == rustix::io::Errno::EXIST {
            anyhow::anyhow!("adapter socket already exists at {}", socket.display())
        } else {
            anyhow::Error::from(error)
                .context(format!("publishing adapter socket {}", socket.display()))
        }
    })?;

    Ok(listener)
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
        let listener = bind_protected_listener(&self.config.socket)?;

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
        self.serve_connection_with_timeout(stream, CONNECTION_IO_TIMEOUT)
    }

    fn serve_connection_with_timeout(
        &mut self,
        stream: &mut UnixStream,
        timeout: Duration,
    ) -> Result<()> {
        stream
            .set_read_timeout(Some(timeout))
            .context("configuring executor observer read timeout")?;
        stream
            .set_write_timeout(Some(timeout))
            .context("configuring executor observer write timeout")?;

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
