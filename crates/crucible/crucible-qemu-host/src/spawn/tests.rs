//! Unit tests for guarded QEMU process spawning, run-directory pinning, and
//! diagnostic trace retention.

use std::env;
use std::error::Error;
use std::io::{self, Read, Seek, SeekFrom};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crucible_engine::ContentHash;
use sha2::Digest as _;

use crate::launch::{
    MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_BYTES, MAXIMUM_RR_CONTROL_BOUNDARY_TRACE_LINES,
    MAXIMUM_RUNTIME_DETERMINISM_TRACE_BYTES, MAXIMUM_RUNTIME_DETERMINISM_TRACE_LINES,
};

use super::*;

mod guarded_probe_and_contract;
mod image_launch;
mod process_isolation;
mod run_directory_pinning;
mod trace_retention;

const PROBE_ENV: &str = "CRUCIBLE_QEMU_SPAWN_CHILD_PROBE";
const SOURCE_FDS_ENV: &str = "CRUCIBLE_QEMU_SPAWN_SOURCE_FDS";
const PINNED_CWD_PROBE_ENV: &str = "CRUCIBLE_QEMU_SPAWN_PINNED_CWD_PROBE";
const PINNED_BLOCK_PROBE_ENV: &str = "CRUCIBLE_QEMU_SPAWN_PINNED_BLOCK_PROBE";
const PDEATH_PARENT_ENV: &str = "CRUCIBLE_QEMU_SPAWN_PDEATH_PARENT_PROBE";
const PDEATH_CHILD_ENV: &str = "CRUCIBLE_QEMU_SPAWN_PDEATH_CHILD_PROBE";
const PDEATH_CHILD_PID_PREFIX: &str = "CRUCIBLE_QEMU_SPAWN_PDEATH_CHILD_PID=";
const ENV_CLEAR_PARENT_PROBE: &str = "CRUCIBLE_QEMU_SPAWN_ENV_CLEAR_PARENT_PROBE";
const ENV_CLEAR_CHILD_PROBE: &str = "CRUCIBLE_QEMU_SPAWN_ENV_CLEAR_CHILD_PROBE";
const INHERITED_ENV_SENTINEL: &str = "CRUCIBLE_QEMU_SPAWN_INHERITED_SENTINEL";
const EXPLICIT_ENV_SENTINEL: &str = "CRUCIBLE_QEMU_SPAWN_EXPLICIT_SENTINEL";
const DESCENDANT_SUPERVISOR_ENV: &str = "CRUCIBLE_QEMU_DESCENDANT_SUPERVISOR";
const GUARDED_PROBE_CHILD_MARKER: &str = "guarded-probe-child";
const GUARDED_PROBE_DESCENDANT_PID: &str = "guarded-probe-descendant.pid";
static TEMP_DIR_SUFFIX: AtomicU64 = AtomicU64::new(0);

fn probe_child_is_active() -> bool {
    Path::new(GUARDED_PROBE_CHILD_MARKER).is_file()
}

fn spawn_unpinned_test_process_with_resources(
    executable: &str,
    args: &[String],
    child_resources: QemuSpawnChildResources,
    envs: &[(&str, &str)],
    operation: &'static str,
    process_contract: Option<&QemuChildProcessContract>,
) -> Result<std::process::Child, QemuSpawnError> {
    let control_fd = child_resources.control_socket.as_raw_fd();
    let shmem_fd = child_resources.shmem_fd.as_raw_fd();
    let wake_fd = child_resources.wake_fd.as_raw_fd();
    let expected_parent_pid = unsafe {
        // SAFETY: `getpid` has no preconditions.
        libc::getpid()
    };
    let process_contract = process_contract.map(|contract| ChildProcessContractRaw {
        cgroup_procs: contract.cgroup_procs.as_ref().map(AsRawFd::as_raw_fd),
        cancellation_event: contract.cancellation_event.as_raw_fd(),
        maximum_file_bytes: contract.maximum_writable_bytes,
        credentials: contract.switch_credentials,
    });

    let mut command = Command::new(executable);
    command
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    for (key, value) in envs {
        command.env(key, value);
    }

    // SAFETY: this test-only unpinned launcher exercises the descriptor and
    // containment setup without a run-directory fixture. Its closure has the
    // same async-signal-safe syscall boundary as the pinned production path.
    unsafe {
        command.pre_exec(move || {
            if let Some(contract) = process_contract {
                install_attempt_process_contract(contract)?;
            }
            if let Some(credentials) = process_contract.and_then(|contract| contract.credentials) {
                install_child_credentials(credentials)?;
            }
            install_child_process_contract(control_fd, shmem_fd, wake_fd, expected_parent_pid)
        });
    }

    command
        .spawn()
        .map_err(|source| QemuSpawnError::Io { operation, source })
}

fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut descriptors = [-1; 2];
    let status = unsafe {
        // SAFETY: `descriptors` provides two writable descriptor slots.
        libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC)
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let read = unsafe {
        // SAFETY: successful pipe2 returned a uniquely owned read descriptor.
        OwnedFd::from_raw_fd(descriptors[0])
    };
    let write = unsafe {
        // SAFETY: successful pipe2 returned a uniquely owned write descriptor.
        OwnedFd::from_raw_fd(descriptors[1])
    };
    Ok((read, write))
}

fn event_fd_for_test() -> io::Result<OwnedFd> {
    event_fd_with_flags(libc::EFD_CLOEXEC | libc::EFD_NONBLOCK)
}

fn event_fd_with_flags(flags: i32) -> io::Result<OwnedFd> {
    let descriptor = unsafe {
        // SAFETY: eventfd has no pointer arguments and returns one new fd.
        libc::eventfd(0, flags)
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: successful eventfd returned a uniquely owned descriptor.
        OwnedFd::from_raw_fd(descriptor)
    })
}

fn write_eventfd(descriptor: RawFd, value: u64) -> io::Result<()> {
    let written = unsafe {
        // SAFETY: `value` is a valid u64 input buffer for eventfd.
        libc::write(
            descriptor,
            (&value as *const u64).cast(),
            std::mem::size_of::<u64>(),
        )
    };
    if written == 8 {
        Ok(())
    } else if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

fn current_file_size_limit() -> io::Result<u64> {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    let status = unsafe {
        // SAFETY: `limit` points to writable storage for one rlimit value.
        libc::getrlimit(libc::RLIMIT_FSIZE, limit.as_mut_ptr())
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: successful getrlimit initialized the complete value.
        limit.assume_init().rlim_cur
    })
}

fn child_probe_fixed_fds() -> Result<(), Box<dyn Error>> {
    assert_fd_open(QEMU_PLUGIN_CONTROL_FD)?;
    assert_fd_open(QEMU_PLUGIN_SHMEM_FD)?;
    assert_fd_open(QEMU_PLUGIN_WAKE_FD)?;
    assert_eq!(fd_size(QEMU_PLUGIN_SHMEM_FD)?, 4096);
    for fd in source_fds_from_env()? {
        assert_fd_closed(fd)?;
    }
    Ok(())
}

fn child_probe_cwd(expected: &Path) -> Result<(), Box<dyn Error>> {
    let actual = std::env::current_dir()?.canonicalize()?;
    assert_eq!(actual, expected);
    child_probe_fixed_fds()
}

struct GuardedProbeFixture {
    directory: tempfile::TempDir,
    _cgroup_read: OwnedFd,
    command: QemuLaunchCommand,
    contract: QemuChildProcessContract,
    prepared: QemuPreparedRunDirectory,
    args: Vec<String>,
}

impl GuardedProbeFixture {
    fn new(
        child_test: &str,
        directory_access: ProbeChildDirectoryAccess,
    ) -> Result<Self, Box<dyn Error>> {
        let executable = env::current_exe()?;
        let command = guarded_resource_test_command()?
            .with_test_executable(executable.to_string_lossy().into_owned());
        let (cgroup_read, cgroup_write) = pipe_pair()?;
        let cancellation = event_fd_for_test()?;
        let contract = QemuChildProcessContract::for_test(
            cgroup_write,
            cancellation,
            current_file_size_limit()?,
        );
        let directory = tempfile::tempdir()?;
        std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
        std::fs::File::create(directory.path().join(crate::DEFAULT_ROOT_OVERLAY_FILE_NAME))?;
        std::fs::File::create(directory.path().join(GUARDED_PROBE_CHILD_MARKER))?;
        if directory_access == ProbeChildDirectoryAccess::WritablePidFile {
            let pid_file = directory.path().join(GUARDED_PROBE_DESCENDANT_PID);
            std::fs::File::create(&pid_file)?;
            std::fs::set_permissions(pid_file, std::fs::Permissions::from_mode(0o666))?;
        }
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o711))?;
        let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
            command.resource_requirements(),
            directory.path(),
            &contract,
        )?;
        let args = vec![String::from("--exact"), child_test.to_owned()];
        Ok(Self {
            directory,
            _cgroup_read: cgroup_read,
            command,
            contract,
            prepared,
            args,
        })
    }

    fn run(
        &self,
        maximum_output_bytes: usize,
        timeout: Duration,
    ) -> Result<QemuGuardedImagePreparationError, Box<dyn Error>> {
        match run_guarded_qemu_setup_probe_inner(
            &self.command,
            GuardedSetupProbeCommand {
                args: &self.args,
                root_overlay: None,
            },
            &[],
            maximum_output_bytes,
            timeout,
            &self.prepared,
            &self.contract,
        ) {
            Err(error) => Ok(error),
            Ok(output) => Err(format!(
                "guarded probe unexpectedly succeeded with status {}",
                output.status
            )
            .into()),
        }
    }

    fn descendant_pid(&self) -> Result<rustix::process::Pid, Box<dyn Error>> {
        let pid =
            std::fs::read_to_string(self.directory.path().join(GUARDED_PROBE_DESCENDANT_PID))?;
        let pid = pid.parse::<i32>()?;
        rustix::process::Pid::from_raw(pid).ok_or_else(|| "descendant reported PID zero".into())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeChildDirectoryAccess {
    ReadOnly,
    WritablePidFile,
}

struct AdoptedDescendant {
    pid: Option<rustix::process::Pid>,
}

impl AdoptedDescendant {
    const fn new(pid: rustix::process::Pid) -> Self {
        Self { pid: Some(pid) }
    }

    fn terminate_and_reap(mut self) -> rustix::io::Result<()> {
        if let Some(pid) = self.pid.take() {
            terminate_and_reap_adopted_descendant(pid)?;
        }
        Ok(())
    }
}

impl Drop for AdoptedDescendant {
    fn drop(&mut self) {
        if let Some(pid) = self.pid.take() {
            let _ = terminate_and_reap_adopted_descendant(pid);
        }
    }
}

fn terminate_and_reap_adopted_descendant(pid: rustix::process::Pid) -> rustix::io::Result<()> {
    if let Err(error) = rustix::process::kill_process(pid, rustix::process::Signal::KILL)
        && error != rustix::io::Errno::SRCH
    {
        return Err(error);
    }

    match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty())? {
        Some((waited, _status)) if waited == pid => Ok(()),
        _ => Err(rustix::io::Errno::CHILD),
    }
}

fn wide_test_process_contract() -> Result<QemuChildProcessContract, Box<dyn Error>> {
    let (_cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    Ok(QemuChildProcessContract::from_unvalidated_test_descriptors(
        cgroup_write,
        cancellation,
        u32::MAX,
        u64::MAX,
        u64::MAX,
    ))
}

fn open_prepared_run_directory_for_test(
    path: &Path,
) -> Result<QemuPreparedRunDirectory, Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let contract = wide_test_process_contract()?;
    std::fs::write(
        path.join(crate::DEFAULT_ROOT_OVERLAY_FILE_NAME),
        b"provisioned",
    )?;
    Ok(QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        path,
        &contract,
    )?)
}

fn guarded_resource_test_command() -> Result<QemuLaunchCommand, Box<dyn Error>> {
    Ok(guarded_resource_test_command_builder()?.build()?)
}

fn guarded_resource_test_command_builder() -> Result<crate::QemuLaunchCommandBuilder, Box<dyn Error>>
{
    let profile = crate::DeterministicLaunchProfile::conservative_default()?;
    let vm = crate::QemuVmLaunchConfig::new(
        "vm-a",
        crate::QemuLaunchArtifact::new(
            ContentHash::from_canonical_material("kernel", "guarded-spawn-test"),
            "/nix/store/33333333333333333333333333333333-crucible-kernel/bzImage",
        ),
        crate::QemuLaunchArtifact::new(
            ContentHash::from_canonical_material("root-image", "guarded-spawn-test"),
            "/nix/store/44444444444444444444444444444444-crucible-root/root.qcow2",
        ),
    );
    let plugin = crate::QemuLaunchPluginConfig::new(
        "/nix/store/22222222222222222222222222222222-crucible-qemu-plugin/lib/libcrucible_qemu_plugin.so",
        0,
    )
    .with_fault_target_node("vm-a");
    Ok(crate::QemuLaunchCommandBuilder::new_for_live_gate(
        profile,
        vm,
        "/nix/store/11111111111111111111111111111111-aos-qemu/bin/qemu-system-x86_64",
        plugin,
        crate::LivePluginGuestArchitecture::X86_64,
    ))
}

fn unique_temp_suffix() -> u64 {
    TEMP_DIR_SUFFIX.fetch_add(1, Ordering::Relaxed)
}

fn assert_fd_open(fd: RawFd) -> Result<(), Box<dyn Error>> {
    let result = unsafe {
        // SAFETY: `fcntl` validates the descriptor number.
        libc::fcntl(fd, libc::F_GETFD)
    };
    if result < 0 {
        return Err(Box::new(io::Error::last_os_error()));
    }
    Ok(())
}

fn assert_fd_closed(fd: RawFd) -> Result<(), Box<dyn Error>> {
    let result = unsafe {
        // SAFETY: `fcntl` validates the descriptor number.
        libc::fcntl(fd, libc::F_GETFD)
    };
    if result >= 0 {
        return Err(format!("source fd {fd} survived exec").into());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EBADF) {
        Ok(())
    } else {
        Err(Box::new(error))
    }
}

fn parse_pdeath_child_pid(stdout: &[u8]) -> Result<u32, Box<dyn Error>> {
    let text = String::from_utf8(stdout.to_vec())?;
    for line in text.lines() {
        if let Some(pid) = line.strip_prefix(PDEATH_CHILD_PID_PREFIX) {
            return Ok(pid.parse()?);
        }
    }
    Err(format!("parent-death child pid marker missing in output: {text}").into())
}

// crucible-lint: allow clippy-disallowed-method -- test polling observes OS process cleanup only.
#[allow(clippy::disallowed_methods)]
fn assert_process_eventually_gone(pid: u32, timeout: Duration) -> Result<(), Box<dyn Error>> {
    // Test-only host wait: this polls for OS process cleanup and never
    // feeds Crucible scenario state, scheduling, or fingerprint material.
    let deadline = Instant::now() + timeout;
    loop {
        match assert_process_is_gone(pid) {
            Ok(()) => return Ok(()),
            Err(error) if Instant::now() < deadline => {
                drop(error);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn fd_size(fd: RawFd) -> Result<i64, Box<dyn Error>> {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        // SAFETY: `stat` points to writable storage for `fstat`.
        libc::fstat(fd, stat.as_mut_ptr())
    };
    if result != 0 {
        return Err(Box::new(io::Error::last_os_error()));
    }
    let stat = unsafe {
        // SAFETY: successful `fstat` initialized `stat`.
        stat.assume_init()
    };
    Ok(stat.st_size)
}

fn fd_seals(fd: RawFd) -> Result<i32, Box<dyn Error>> {
    let seals = unsafe {
        // SAFETY: `fcntl(F_GET_SEALS)` reads metadata from the live test fd.
        libc::fcntl(fd, libc::F_GET_SEALS)
    };
    if seals < 0 {
        return Err(Box::new(io::Error::last_os_error()));
    }
    Ok(seals)
}

fn assert_process_is_gone(pid: u32) -> Result<(), Box<dyn Error>> {
    let pid = libc::pid_t::try_from(pid)?;
    let result = unsafe {
        // SAFETY: `kill(pid, 0)` only probes process existence.
        libc::kill(pid, 0)
    };
    if result == 0 {
        return Err("child process still exists after QemuNodeChild drop".into());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(Box::new(error))
    }
}

fn source_fds_from_env() -> Result<Vec<RawFd>, Box<dyn Error>> {
    let raw = env::var(SOURCE_FDS_ENV)?;
    raw.split(',')
        .map(|part| part.parse::<RawFd>().map_err(Into::into))
        .collect()
}
