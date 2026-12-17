//! Confined sandbox PID 1 trampoline and exec agent (`aos-sbx-init`).
//!
//! Installs the fixed 3-rule seccomp filter (`Confine.initRules`) before
//! reading any input and links `/run/secrets -> /run/host/credentials`.
//!
//! When running as sandbox PID 1, forks a dedicated exec agent child into
//! `/sys/fs/cgroup/aos-agent.scope` (preserving FD 3 `exec.sock`), runs
//! Phase-1 native AOS container setup (`/usr/lib/aos-container/setup`), and
//! `execve`s `/lib/systemd/systemd` as PID 1 so the sandbox boots full guest
//! systemd and native AOS abilities under the inherited seccomp profile.
//! Non-PID-1 test invocations run `run_agent_loop` directly in-process.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aos_sandbox_core::init_proto::{ALLOWED_SIGNALS, Control, MAX_CMDS, Reply};
use serde_json::{Value, json};

use crate::sys::{
    atomic_write_file, create_pipe, install_init_seccomp_filter_for_mode, recv_msg_with_fds,
    send_msg_with_fds,
};

const LISTEN_FD: RawFd = 3;
const MAX_REQ_BYTES: usize = 65_536;
const JOBS_DIR: &str = "/run/aos/jobs";
const GUEST_SYSTEMD_PATH: &str = "/lib/systemd/systemd";
const CONTAINER_SETUP_PATH: &str = "/usr/lib/aos-container/setup";
const CONTAINER_DEPLOYMENT_PATH: &str = "/usr/lib/aos-container/native-deployment";
const AGENT_CGROUP_SCOPE: &str = "/sys/fs/cgroup/aos-agent.scope";

struct AttachedProc {
    pid: libc::pid_t,
    session_id: u64,
    uid: u32,
    gid: u32,
    tty: bool,
    command: String,
    conn: OwnedFd,
    disconnect_kill_at: Option<Instant>,
    exec_deadline: Option<Instant>,
    timed_out: bool,
}

struct JobRecord {
    id: u16,
    pid: Option<libc::pid_t>,
    done: Option<Reply>,
    limit: u64,
    captured: u64,
    dropped: u64,
    written: u64,
    output_pipe: Option<OwnedFd>,
    output_file: Option<File>,
    waiters: Vec<OwnedFd>,
    log_followers: Vec<(OwnedFd, u64)>,
    exec_deadline: Option<Instant>,
    kill_deadline: Option<Instant>,
    timed_out: bool,
}

struct InitState {
    listen_fd: RawFd,
    jobs_dir: PathBuf,
    next_job_id: u16,
    attached: BTreeMap<libc::pid_t, AttachedProc>,
    jobs: BTreeMap<u16, JobRecord>,
    job_by_pid: BTreeMap<libc::pid_t, u16>,
    exit_requested: bool,
}

impl InitState {
    fn new(listen_fd: RawFd, jobs_dir: PathBuf) -> Self {
        Self {
            listen_fd,
            jobs_dir,
            next_job_id: 1,
            attached: BTreeMap::new(),
            jobs: BTreeMap::new(),
            job_by_pid: BTreeMap::new(),
            exit_requested: false,
        }
    }
}

/// Entry point for `aos-sbx-init` (PID 1 inside a sandbox).
///
/// Honors `--ephemeral` on the command line or `AOS_SBX_INIT_MODE=ephemeral`
/// to run `run_agent_loop` directly as PID 1 (notifying `READY=1` over
/// `NOTIFY_SOCKET` without booting guest `systemd`).
///
/// # Errors
/// Returns an I/O error if seccomp installation or listener setup fails.
pub fn run_init() -> io::Result<()> {
    let ephemeral = std::env::args().skip(1).any(|arg| arg == "--ephemeral")
        || std::env::var("AOS_SBX_INIT_MODE")
            .ok()
            .is_some_and(|v| v == "ephemeral");
    run_init_with_mode(LISTEN_FD, Path::new(JOBS_DIR), true, ephemeral)
}

/// Runs the `aos-sbx-init` event loop against an explicit `SOCK_SEQPACKET`
/// listener FD and job-capture directory in standard (`systemd`) mode.
///
/// # Errors
/// Returns an I/O error if `listen_fd` is not a `SOCK_SEQPACKET` socket, or if
/// seccomp installation or listener setup fails.
pub fn run_init_with_config(
    listen_fd: RawFd,
    jobs_dir: &Path,
    link_secrets: bool,
) -> io::Result<()> {
    run_init_with_mode(listen_fd, jobs_dir, link_secrets, false)
}

/// Runs the `aos-sbx-init` event loop with explicit `ephemeral` direct-PID-1
/// mode control.
///
/// When `ephemeral` is `true`, `aos-sbx-init` installs the identical 3-rule
/// `Sandbox.Confine` seccomp filter, links `/run/secrets`, immediately sends
/// `READY=1\n` to `NOTIFY_SOCKET`, and serves `exec.sock` directly as PID 1
/// without launching guest `systemd` or `/usr/lib/aos-container/setup`.
///
/// # Errors
/// Returns an I/O error if `listen_fd` is not a `SOCK_SEQPACKET` socket, or if
/// seccomp installation or listener setup fails.
pub fn run_init_with_mode(
    listen_fd: RawFd,
    jobs_dir: &Path,
    link_secrets: bool,
    ephemeral: bool,
) -> io::Result<()> {
    verify_seqpacket_listener(listen_fd)?;
    set_cloexec(listen_fd)?;

    // Hardening MUST happen before reading any byte controlled by the payload,
    // and before forking the exec agent or exec'ing guest systemd.
    install_init_seccomp_filter_for_mode(ephemeral)?;

    if link_secrets {
        let _ = fs::create_dir_all("/run");
        let _ = std::os::unix::fs::symlink("/run/host/credentials", "/run/secrets");
    }
    let _ = fs::create_dir_all(jobs_dir);

    if link_secrets && std::process::id() == 1 {
        if ephemeral {
            notify_systemd_ready();
            return run_agent_loop(listen_fd, jobs_dir);
        }
        return handoff_to_systemd(listen_fd, jobs_dir);
    }

    if ephemeral {
        notify_systemd_ready();
    }
    run_agent_loop(listen_fd, jobs_dir)
}

/// Sends `READY=1\n` to `NOTIFY_SOCKET` (when configured by `systemd-nspawn`)
/// so ephemeral direct-PID-1 sandboxes reach `Running` in ~1-2 ms without
/// booting guest `systemd`.
pub fn notify_systemd_ready() {
    let Ok(raw_sock) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if raw_sock.is_empty() {
        return;
    }
    let Ok(sock) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let payload = b"READY=1\n";
    if let Some(abstract_name) = raw_sock.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt as _;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name) {
            let _ = sock.send_to_addr(payload, &addr);
        }
    } else {
        let _ = sock.send_to(payload, &raw_sock);
    }
}

/// Forks the exec/job agent into a dedicated leaf cgroup scope
/// (`/sys/fs/cgroup/aos-agent.scope`) so guest `systemd` can enable controllers
/// on the root cgroup without hitting Linux cgroupv2 `EBUSY`, runs Phase-1
/// native container setup, and replaces PID 1 with `/lib/systemd/systemd`
/// under the inherited seccomp filter.
fn handoff_to_systemd(listen_fd: RawFd, jobs_dir: &Path) -> io::Result<()> {
    for required in [
        GUEST_SYSTEMD_PATH,
        CONTAINER_SETUP_PATH,
        CONTAINER_DEPLOYMENT_PATH,
    ] {
        if !Path::new(required).exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("sandbox base image missing required runtime asset `{required}`"),
            ));
        }
    }

    let (sync_r, sync_w) = create_pipe()?;

    // SAFETY: Single-threaded PID 1 forking the exec agent before exec'ing guest systemd.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        drop(sync_r);
        // SAFETY: Ensure the agent exits cleanly if PID 1 guest systemd terminates.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
            if libc::getppid() != 1 {
                libc::_exit(0);
            }
        }

        // Move out of the root cgroup before guest systemd inspects `cgroup.procs`.
        let scope = Path::new(AGENT_CGROUP_SCOPE);
        if fs::create_dir_all(scope).is_ok() {
            let _ = fs::write(
                scope.join("cgroup.procs"),
                format!("{}\n", std::process::id()),
            );
        }

        let ready = [1u8];
        // SAFETY: Signaling PID 1 over CLOEXEC sync pipe that cgroup placement is complete.
        let _ = unsafe { libc::write(sync_w.as_raw_fd(), ready.as_ptr().cast(), ready.len()) };
        drop(sync_w);

        let code = match run_agent_loop(listen_fd, jobs_dir) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        // SAFETY: Exiting forked agent child without unwinding into PID 1 path.
        unsafe { libc::_exit(code) };
    }

    drop(sync_w);
    let mut ack = [0u8; 1];
    // SAFETY: Waiting for the agent child to move into its leaf cgroup scope.
    let _ = unsafe { libc::read(sync_r.as_raw_fd(), ack.as_mut_ptr().cast(), ack.len()) };
    drop(sync_r);

    // Guest systemd must not inherit `exec.sock` (FD 3) or socket-activation env vars.
    // SAFETY: Closing `listen_fd` in PID 1; the forked agent retains ownership.
    unsafe {
        let _ = libc::close(listen_fd);
    }

    // Run Phase-1 native container setup (`ExecutionPolicy::Installation`) before
    // `execve`ing guest systemd so bootstrap units (D-Bus, container startup,
    // `/etc/aos/init.json`) and `.aos-container-ready` (bound to PID 1's start
    // time, which persists across `execve`) exist before systemd parses units.
    run_container_setup()?;

    let c_systemd = CString::new(GUEST_SYSTEMD_PATH)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid systemd path"))?;
    let argv_ptrs = [c_systemd.as_ptr(), std::ptr::null()];

    let mut env_cstrings: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars() {
        if matches!(
            k.as_str(),
            "LISTEN_FDS"
                | "LISTEN_PID"
                | "LISTEN_FDNAMES"
                | "SYSTEMD_UNIT_PATH"
                | "SYSTEMD_GENERATOR_PATH"
                | "PATH"
                | "AOS_RUNTIME"
        ) {
            continue;
        }
        if let Ok(pair) = CString::new(format!("{k}={v}")) {
            env_cstrings.push(pair);
        }
    }
    if let Ok(rt) = CString::new("AOS_RUNTIME=container") {
        env_cstrings.push(rt);
    }
    if let Ok(unit_path) = CString::new(
        "SYSTEMD_UNIT_PATH=/etc/systemd/system:/run/systemd/system:/usr/lib/systemd/system",
    ) {
        env_cstrings.push(unit_path);
    }
    if let Ok(gen_path) = CString::new("SYSTEMD_GENERATOR_PATH=/etc/systemd/system-generators") {
        env_cstrings.push(gen_path);
    }
    if let Ok(path_env) = CString::new(
        "PATH=/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ) {
        env_cstrings.push(path_env);
    }
    let mut envp_ptrs: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    // SAFETY: `c_systemd`, `argv_ptrs`, and `envp_ptrs` are NUL-terminated and valid.
    unsafe {
        libc::execve(c_systemd.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
    }
    Err(io::Error::last_os_error())
}

/// Runs `/usr/lib/aos-container/setup --setup-only` synchronously under PID 1's
/// seccomp profile before handing PID 1 off to guest `systemd`.
fn run_container_setup() -> io::Result<()> {
    let c_setup = CString::new(CONTAINER_SETUP_PATH)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid setup path"))?;
    let c_arg = CString::new("--setup-only")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid setup arg"))?;
    let argv_ptrs = [c_setup.as_ptr(), c_arg.as_ptr(), std::ptr::null()];
    let env_cstrings = [
        CString::new("AOS_RUNTIME=container")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad env"))?,
        CString::new("NIX_REMOTE=local")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad env"))?,
        CString::new("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad env"))?,
    ];
    let mut envp_ptrs: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    // SAFETY: Single-threaded PID 1 forking Phase-1 setup helper before exec'ing systemd.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: Child immediately execs `/usr/lib/aos-container/setup --setup-only`.
        unsafe {
            libc::execve(c_setup.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: Waiting for the direct Phase-1 setup child process.
        let rc = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break;
    }

    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "container setup `{CONTAINER_SETUP_PATH}` failed with wait status {status}"
        )))
    }
}

fn run_agent_loop(listen_fd: RawFd, jobs_dir: &Path) -> io::Result<()> {
    let sig_fd = setup_signalfd()?;
    set_nonblocking(listen_fd)?;

    let mut state = InitState::new(listen_fd, jobs_dir.to_path_buf());
    let mut buf = vec![0u8; MAX_REQ_BYTES];

    while !state.exit_requested {
        let mut pollfds = Vec::new();
        pollfds.push(libc::pollfd {
            fd: state.listen_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        pollfds.push(libc::pollfd {
            fd: sig_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });

        let attached_pids: Vec<libc::pid_t> = state.attached.keys().copied().collect();
        for &pid in &attached_pids {
            if let Some(proc_info) = state.attached.get(&pid)
                && proc_info.disconnect_kill_at.is_none()
            {
                pollfds.push(libc::pollfd {
                    fd: proc_info.conn.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                });
            }
        }

        let job_ids: Vec<u16> = state.jobs.keys().copied().collect();
        for &jid in &job_ids {
            if let Some(job) = state.jobs.get(&jid)
                && let Some(pipe_fd) = &job.output_pipe
            {
                pollfds.push(libc::pollfd {
                    fd: pipe_fd.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                });
            }
        }

        let timeout_ms = next_timeout_ms(&state);
        // SAFETY: `pollfds` is a valid contiguous slice of `libc::pollfd`.
        let rc = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        // 1. Handle signals (SIGCHLD, SIGTERM, SIGINT).
        if pollfds[1].revents & libc::POLLIN != 0 {
            drain_signals(sig_fd.as_fd(), &mut state);
        }

        // 2. Accept new connections on FD 3.
        if pollfds[0].revents & libc::POLLIN != 0 {
            accept_connections(&mut state, &mut buf);
        }

        // 3. Handle client control messages / disconnects on attached commands.
        let mut cursor = 2usize;
        for &pid in &attached_pids {
            let needs_poll = state
                .attached
                .get(&pid)
                .is_some_and(|p| p.disconnect_kill_at.is_none());
            if !needs_poll {
                continue;
            }
            let revents = pollfds.get(cursor).map_or(0, |p| p.revents);
            cursor += 1;
            if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                handle_attached_client_event(&mut state, pid);
            }
        }

        // 4. Drain output pipes from detached jobs.
        for &jid in &job_ids {
            let has_pipe = state
                .jobs
                .get(&jid)
                .is_some_and(|j| j.output_pipe.is_some());
            if !has_pipe {
                continue;
            }
            let revents = pollfds.get(cursor).map_or(0, |p| p.revents);
            cursor += 1;
            if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                drain_job_output(&mut state, jid);
            }
        }

        // 5. Enforce 5-second SIGKILL deadline for disconnected attached commands
        //    and per-command execution timeouts (SIGTERM -> 5s -> SIGKILL, exit 124).
        // Guest PID 1 uses monotonic host clock for deadlines (not Crucible state).
        #[allow(clippy::disallowed_methods)]
        let now = Instant::now();
        for proc_info in state.attached.values_mut() {
            if let Some(deadline) = proc_info.exec_deadline
                && now >= deadline
                && !proc_info.timed_out
            {
                proc_info.timed_out = true;
                proc_info.exec_deadline = None;
                // SAFETY: Sending SIGTERM to timed-out child's process group.
                let _ = unsafe { libc::kill(-proc_info.pid, libc::SIGTERM) };
                if proc_info.disconnect_kill_at.is_none() {
                    proc_info.disconnect_kill_at = Some(now + Duration::from_secs(5));
                }
            }
            if let Some(deadline) = proc_info.disconnect_kill_at
                && now >= deadline
            {
                // SAFETY: Sending SIGKILL to child's session/process group.
                let _ = unsafe { libc::kill(-proc_info.pid, libc::SIGKILL) };
                proc_info.disconnect_kill_at = Some(now + Duration::from_secs(60));
            }
        }
        for job in state.jobs.values_mut() {
            let Some(pid) = job.pid else {
                continue;
            };
            if let Some(deadline) = job.exec_deadline
                && now >= deadline
                && !job.timed_out
            {
                job.timed_out = true;
                job.exec_deadline = None;
                // SAFETY: Sending SIGTERM to timed-out detached job's process group.
                let _ = unsafe { libc::kill(-pid, libc::SIGTERM) };
                job.kill_deadline = Some(now + Duration::from_secs(5));
            }
            if let Some(deadline) = job.kill_deadline
                && now >= deadline
            {
                // SAFETY: Escalating timed-out detached job to SIGKILL.
                let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
                job.kill_deadline = Some(now + Duration::from_secs(60));
            }
        }

        // 6. Reap any exited children.
        reap_children(&mut state);
    }

    Ok(())
}

fn verify_seqpacket_listener(fd: RawFd) -> io::Result<()> {
    let mut sock_type: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_TYPE)` writes one `c_int` into `sock_type`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&raw mut sock_type).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if sock_type != libc::SOCK_SEQPACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected SOCK_SEQPACKET listener on fd {fd}, got type {sock_type}"),
        ));
    }
    Ok(())
}

fn setup_signalfd() -> io::Result<OwnedFd> {
    let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: Standard POSIX sigset manipulation.
    unsafe {
        libc::sigemptyset(mask.as_mut_ptr());
        libc::sigaddset(mask.as_mut_ptr(), libc::SIGCHLD);
        libc::sigaddset(mask.as_mut_ptr(), libc::SIGTERM);
        libc::sigaddset(mask.as_mut_ptr(), libc::SIGINT);
        libc::sigaddset(mask.as_mut_ptr(), libc::SIGRTMIN() + 3);
        if libc::sigprocmask(libc::SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, mask.as_ptr(), libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn set_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: Valid `fcntl` FD-flag query and update on an open descriptor.
    // `FD_CLOEXEC` is preserved across `fork()` (so the forked exec-agent child
    // keeps `listen_fd`) and automatically closes `fd` across every `execve()`
    // (guest `systemd`, setup helper, and all spawned sandbox commands).
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: Valid `fcntl` calls on an open FD.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn next_timeout_ms(state: &InitState) -> i32 {
    #[allow(clippy::disallowed_methods)]
    let now = Instant::now();
    let mut min_wait: Option<Duration> = None;
    for proc_info in state.attached.values() {
        for deadline in [proc_info.disconnect_kill_at, proc_info.exec_deadline]
            .into_iter()
            .flatten()
        {
            let rem = deadline.saturating_duration_since(now);
            min_wait = Some(min_wait.map_or(rem, |cur| cur.min(rem)));
        }
    }
    for job in state.jobs.values() {
        for deadline in [job.exec_deadline, job.kill_deadline].into_iter().flatten() {
            let rem = deadline.saturating_duration_since(now);
            min_wait = Some(min_wait.map_or(rem, |cur| cur.min(rem)));
        }
    }
    match min_wait {
        Some(dur) => i32::try_from(dur.as_millis()).unwrap_or(1000).max(10),
        None => 1000,
    }
}

fn drain_signals(sig_fd: BorrowedFd<'_>, state: &mut InitState) {
    let mut info = std::mem::MaybeUninit::<libc::signalfd_siginfo>::uninit();
    loop {
        // SAFETY: Reading fixed `signalfd_siginfo` struct from `sig_fd`.
        let n = unsafe {
            libc::read(
                sig_fd.as_raw_fd(),
                info.as_mut_ptr().cast(),
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if n <= 0 {
            break;
        }
        // SAFETY: `read` returned full struct.
        let sig = unsafe { info.assume_init() }.ssi_signo as i32;
        if sig == libc::SIGTERM || sig == libc::SIGINT || sig == libc::SIGRTMIN() + 3 {
            state.exit_requested = true;
        }
    }
    reap_children(state);
}

fn accept_connections(state: &mut InitState, buf: &mut [u8]) {
    loop {
        // SAFETY: Non-blocking `accept4` on inherited listener FD.
        let raw_fd = unsafe {
            libc::accept4(
                state.listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            break;
        }
        // SAFETY: `accept4` returned a valid connected socket FD.
        let conn = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        handle_new_connection(state, conn, buf);
    }
}

fn handle_new_connection(state: &mut InitState, conn: OwnedFd, buf: &mut [u8]) {
    let Ok((n, fds)) = recv_msg_with_fds(conn.as_fd(), buf, 4) else {
        return;
    };
    if n == 0 {
        return;
    }
    let Ok(req) = serde_json::from_slice::<Value>(&buf[..n]) else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };

    let Some(action) = req.get("do").and_then(Value::as_str) else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };

    match action {
        "spawn" => handle_spawn(state, conn, &req, fds),
        "jobs" => handle_jobs_list(state, conn, fds),
        "sessions" => handle_sessions_list(state, conn, fds),
        "logs" => handle_job_logs(state, conn, &req, fds),
        "wait" => handle_job_wait(state, conn, &req),
        "kill" => handle_job_kill(state, conn, &req),
        _ => {
            let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ENOSYS as u16), &[]);
        }
    }
}

fn handle_spawn(state: &mut InitState, conn: OwnedFd, req: &Value, fds: Vec<OwnedFd>) {
    let argv: Vec<String> = req
        .get("argv")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if argv.is_empty() {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    }

    let cwd = req
        .get("cwd")
        .and_then(Value::as_str)
        .unwrap_or("/work")
        .to_string();
    let uid = req.get("uid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let gid = req.get("gid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let session_id = req.get("sessionId").and_then(Value::as_u64).unwrap_or(0);
    let command_summary = argv.join(" ");
    let mut groups: Vec<u32> = req
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_u64().and_then(|g| u32::try_from(g).ok()))
        .take(64)
        .collect();
    if !groups.contains(&gid) {
        groups.insert(0, gid);
    }
    let tty = req.get("tty").and_then(Value::as_bool).unwrap_or(false);
    let detach = req.get("detach").and_then(Value::as_bool).unwrap_or(false);
    let base_limit = req
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(aos_sandbox_core::init_proto::DEFAULT_LIMIT);
    let stdout_limit = req.get("stdoutLimit").and_then(Value::as_u64);
    let stderr_limit = req.get("stderrLimit").and_then(Value::as_u64);
    let limit = match (stdout_limit, stderr_limit) {
        (Some(a), Some(b)) => a.saturating_add(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => base_limit,
    };
    #[allow(clippy::disallowed_methods)]
    let exec_deadline = req
        .get("timeout")
        .and_then(Value::as_u64)
        .filter(|&s| s > 0)
        .map(|secs| Instant::now() + Duration::from_secs(secs));
    let rows = req.get("rows").and_then(Value::as_u64).unwrap_or(24) as u16;
    let cols = req.get("cols").and_then(Value::as_u64).unwrap_or(80) as u16;
    let env_entries = parse_env_list(req);

    let total_active = state.attached.len() + state.jobs.len();
    if total_active >= MAX_CMDS {
        let evict_id = state
            .jobs
            .iter()
            .find_map(|(&id, j)| j.done.is_some().then_some(id));
        if let Some(old_id) = evict_id {
            state.jobs.remove(&old_id);
            let _ = fs::remove_dir_all(state.jobs_dir.join(old_id.to_string()));
        } else {
            let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EAGAIN as u16), &[]);
            return;
        }
    }

    if detach {
        let job_id = state.next_job_id;
        state.next_job_id = state.next_job_id.wrapping_add(1).max(1);
        let job_dir = state.jobs_dir.join(job_id.to_string());
        if fs::create_dir_all(&job_dir).is_err() {
            let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EIO as u16), &[]);
            return;
        }
        let Ok(out_file) = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(job_dir.join("output"))
        else {
            let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EIO as u16), &[]);
            return;
        };
        let Ok((pipe_r, pipe_w)) = create_pipe() else {
            let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EMFILE as u16), &[]);
            return;
        };
        let _ = set_nonblocking(pipe_r.as_raw_fd());

        match spawn_child_process(
            &argv,
            &env_entries,
            &cwd,
            uid,
            gid,
            &groups,
            ChildStdio::DetachedPipe(pipe_w),
        ) {
            Ok(pid) => {
                state.job_by_pid.insert(pid, job_id);
                state.jobs.insert(
                    job_id,
                    JobRecord {
                        id: job_id,
                        pid: Some(pid),
                        done: None,
                        limit,
                        captured: 0,
                        dropped: 0,
                        written: 0,
                        output_pipe: Some(pipe_r),
                        output_file: Some(out_file),
                        waiters: Vec::new(),
                        log_followers: Vec::new(),
                        exec_deadline,
                        kill_deadline: None,
                        timed_out: false,
                    },
                );
                let _ = send_reply(conn.as_fd(), Reply::Started(job_id), &[]);
            }
            Err(errno) => {
                let _ = send_reply(conn.as_fd(), Reply::Failed(errno), &[]);
            }
        }
        return;
    }

    if tty {
        ensure_user_runtime_dir(uid, gid);
        match open_pty_pair(rows, cols) {
            Ok((master, slave)) => {
                match spawn_child_process(
                    &argv,
                    &env_entries,
                    &cwd,
                    uid,
                    gid,
                    &groups,
                    ChildStdio::PtySlave(slave),
                ) {
                    Ok(pid) => {
                        let _ = set_nonblocking(conn.as_raw_fd());
                        let _ = send_reply(conn.as_fd(), Reply::Started(0), &[master.as_raw_fd()]);
                        drop(master);
                        state.attached.insert(
                            pid,
                            AttachedProc {
                                pid,
                                session_id,
                                uid,
                                gid,
                                tty: true,
                                command: command_summary,
                                conn,
                                disconnect_kill_at: None,
                                exec_deadline,
                                timed_out: false,
                            },
                        );
                    }
                    Err(errno) => {
                        let _ = send_reply(conn.as_fd(), Reply::Failed(errno), &[]);
                    }
                }
            }
            Err(errno) => {
                let _ = send_reply(conn.as_fd(), Reply::Failed(errno), &[]);
            }
        }
        return;
    }

    if fds.len() != 3 {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    }
    let mut fd_iter = fds.into_iter();
    let (Some(in_fd), Some(out_fd), Some(err_fd)) =
        (fd_iter.next(), fd_iter.next(), fd_iter.next())
    else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };

    match spawn_child_process(
        &argv,
        &env_entries,
        &cwd,
        uid,
        gid,
        &groups,
        ChildStdio::Pipes(in_fd, out_fd, err_fd),
    ) {
        Ok(pid) => {
            let _ = set_nonblocking(conn.as_raw_fd());
            let _ = send_reply(conn.as_fd(), Reply::Started(0), &[]);
            state.attached.insert(
                pid,
                AttachedProc {
                    pid,
                    session_id,
                    uid,
                    gid,
                    tty: false,
                    command: command_summary,
                    conn,
                    disconnect_kill_at: None,
                    exec_deadline,
                    timed_out: false,
                },
            );
        }
        Err(errno) => {
            let _ = send_reply(conn.as_fd(), Reply::Failed(errno), &[]);
        }
    }
}

enum ChildStdio {
    Pipes(OwnedFd, OwnedFd, OwnedFd),
    PtySlave(OwnedFd),
    DetachedPipe(OwnedFd),
}

enum EnvSpec {
    Literal(String, String),
    Credential(String, String),
}

fn parse_env_list(req: &Value) -> Vec<EnvSpec> {
    let mut out = Vec::new();
    let Some(arr) = req.get("env").and_then(Value::as_array) else {
        return out;
    };
    for item in arr {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            continue;
        };
        if let Some(val) = item.get("value").and_then(Value::as_str) {
            out.push(EnvSpec::Literal(name.to_string(), val.to_string()));
        } else if let Some(cred) = item.get("credential").and_then(Value::as_str) {
            out.push(EnvSpec::Credential(name.to_string(), cred.to_string()));
        }
    }
    out
}

fn ensure_user_runtime_dir(uid: u32, gid: u32) {
    let dir = format!("/run/user/{uid}");
    let _ = fs::create_dir_all(&dir);
    if let Ok(c_dir) = CString::new(dir) {
        // SAFETY: Valid NUL-terminated path for chmod/chown on user runtime directory.
        unsafe {
            let _ = libc::chmod(c_dir.as_ptr(), 0o700);
            let _ = libc::chown(c_dir.as_ptr(), uid, gid);
        }
    }
}

fn spawn_child_process(
    argv: &[String],
    env_specs: &[EnvSpec],
    cwd: &str,
    uid: u32,
    gid: u32,
    groups: &[u32],
    stdio: ChildStdio,
) -> Result<libc::pid_t, u16> {
    let (err_r, err_w) = create_pipe().map_err(|_| libc::EMFILE as u16)?;

    // Resolve env specs before fork except credential reading which can also happen cleanly in child.
    let c_argv: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|_| libc::EINVAL as u16))
        .collect::<Result<Vec<_>, _>>()?;
    let c_cwd = CString::new(cwd).map_err(|_| libc::EINVAL as u16)?;

    let mut env_pairs: Vec<CString> = Vec::with_capacity(env_specs.len());
    for spec in env_specs {
        let val = match spec {
            EnvSpec::Literal(k, v) => format!("{k}={v}"),
            EnvSpec::Credential(k, cred) => {
                let raw =
                    fs::read_to_string(format!("/run/host/credentials/{cred}")).map_err(|err| {
                        u16::try_from(err.raw_os_error().unwrap_or(libc::ENOENT))
                            .unwrap_or(libc::EIO as u16)
                    })?;
                format!("{k}={raw}")
            }
        };
        env_pairs.push(CString::new(val).map_err(|_| libc::EINVAL as u16)?);
    }

    // SAFETY: Single-threaded PID 1 forking a child that immediately sets up stdio,
    // resets signal masks, drops credentials, chdirs, and execs.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EAGAIN);
        return Err(u16::try_from(e).unwrap_or(libc::EAGAIN as u16));
    }

    if pid == 0 {
        drop(err_r);
        child_exec_inner(&c_argv, &env_pairs, &c_cwd, uid, gid, groups, stdio, err_w);
    }

    drop(err_w);
    drop(stdio);

    let mut errno_buf = [0u8; 4];
    // SAFETY: Reading optional 4-byte exec error code from CLOEXEC sync pipe.
    let n = unsafe {
        libc::read(
            err_r.as_raw_fd(),
            errno_buf.as_mut_ptr().cast(),
            errno_buf.len(),
        )
    };
    if n == 4 {
        let errno = i32::from_ne_bytes(errno_buf);
        let mut status = 0;
        // SAFETY: Reap immediately failed child.
        let _ = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        return Err(u16::try_from(errno).unwrap_or(libc::ENOENT as u16));
    }

    Ok(pid)
}

fn apply_supplementary_groups(gid: u32, groups: &[u32]) -> io::Result<()> {
    // SAFETY: Pointer and length refer to a valid slice of `libc::gid_t`.
    let rc = unsafe {
        if groups.is_empty() {
            let gids = [gid];
            libc::setgroups(1, gids.as_ptr())
        } else {
            libc::setgroups(groups.len(), groups.as_ptr())
        }
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn child_exec_inner(
    c_argv: &[CString],
    c_envp: &[CString],
    c_cwd: &CString,
    uid: u32,
    gid: u32,
    groups: &[u32],
    stdio: ChildStdio,
    err_w: OwnedFd,
) -> ! {
    let fail = |errno: i32| -> ! {
        let bytes = errno.to_ne_bytes();
        // SAFETY: Reporting errno back to parent over CLOEXEC pipe.
        let _ = unsafe { libc::write(err_w.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        // SAFETY: Terminating failed child without running destructors.
        unsafe { libc::_exit(126) };
    };

    // Unblock signals inherited from signalfd mask.
    // SAFETY: Restoring empty signal mask in forked child.
    unsafe {
        let mut empty = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        libc::sigemptyset(empty.as_mut_ptr());
        libc::sigprocmask(libc::SIG_SETMASK, empty.as_ptr(), std::ptr::null_mut());
        libc::setsid();
    }

    match stdio {
        ChildStdio::Pipes(in_fd, out_fd, err_fd) => {
            // SAFETY: Duplicating fresh pipe FDs onto standard descriptors.
            unsafe {
                let _ = libc::dup2(in_fd.as_raw_fd(), 0);
                let _ = libc::dup2(out_fd.as_raw_fd(), 1);
                let _ = libc::dup2(err_fd.as_raw_fd(), 2);
            }
        }
        ChildStdio::PtySlave(slave) => {
            // SAFETY: Setting controlling terminal and standard descriptors.
            unsafe {
                let _ = libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY as libc::Ioctl, 0);
                let _ = libc::dup2(slave.as_raw_fd(), 0);
                let _ = libc::dup2(slave.as_raw_fd(), 1);
                let _ = libc::dup2(slave.as_raw_fd(), 2);
            }
        }
        ChildStdio::DetachedPipe(pipe_w) => {
            // SAFETY: Redirecting stdin to /dev/null and stdout/stderr to capture pipe.
            unsafe {
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                if devnull >= 0 {
                    let _ = libc::dup2(devnull, 0);
                    if devnull > 2 {
                        libc::close(devnull);
                    }
                }
                let _ = libc::dup2(pipe_w.as_raw_fd(), 1);
                let _ = libc::dup2(pipe_w.as_raw_fd(), 2);
            }
        }
    }

    // Drop groups, group, and user in exact required order.
    if let Err(err) = apply_supplementary_groups(gid, groups) {
        fail(err.raw_os_error().unwrap_or(libc::EPERM));
    }
    // SAFETY: Standard POSIX credential drop in child process.
    unsafe {
        if libc::setgid(gid) != 0 {
            fail(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM),
            );
        }
        if libc::setuid(uid) != 0 {
            fail(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM),
            );
        }
        if libc::chdir(c_cwd.as_ptr()) != 0 {
            fail(
                io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT),
            );
        }
    }

    let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut envp_ptrs: Vec<*const libc::c_char> = c_envp.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    // Search PATH if argv[0] contains no '/'.
    let prog = &c_argv[0];
    if prog.as_bytes().contains(&b'/') {
        // SAFETY: `prog`, `argv_ptrs`, and `envp_ptrs` are NUL-terminated.
        unsafe {
            libc::execve(prog.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
    } else {
        let path_val = c_envp
            .iter()
            .filter_map(|e| e.to_str().ok())
            .find_map(|s| s.strip_prefix("PATH="))
            .unwrap_or("/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin");
        if let Ok(prog_str) = prog.to_str() {
            for dir in path_val.split(':') {
                if let Ok(candidate) = CString::new(format!("{dir}/{prog_str}")) {
                    // SAFETY: `candidate`, `argv_ptrs`, and `envp_ptrs` are valid.
                    unsafe {
                        libc::execve(candidate.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                    }
                }
            }
        }
    }

    fail(
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOENT),
    )
}

fn open_pty_pair(rows: u16, cols: u16) -> Result<(OwnedFd, OwnedFd), u16> {
    // SAFETY: Opening `/dev/ptmx` inside sandbox's private `devpts`.
    let master_raw = unsafe {
        libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if master_raw < 0 {
        return Err(libc::EIO as u16);
    }
    // SAFETY: Valid new PTY master FD.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    let unlock: libc::c_int = 0;
    // SAFETY: `TIOCSPTLCK` unlocks the PTY slave.
    if unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCSPTLCK as libc::Ioctl,
            &raw const unlock,
        )
    } != 0
    {
        return Err(libc::EIO as u16);
    }

    let mut pty_num: libc::c_uint = 0;
    // SAFETY: `TIOCGPTN` retrieves the slave PTY number.
    if unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCGPTN as libc::Ioctl,
            &raw mut pty_num,
        )
    } != 0
    {
        return Err(libc::EIO as u16);
    }

    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: Setting initial PTY window size.
    let _ = unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCSWINSZ as libc::Ioctl,
            &raw const ws,
        )
    };

    let slave_path = CString::new(format!("/dev/pts/{pty_num}")).map_err(|_| libc::EIO as u16)?;
    // SAFETY: Opening slave PTY device without making it PID 1's controlling terminal.
    let slave_raw = unsafe {
        libc::open(
            slave_path.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(libc::EIO as u16);
    }
    // SAFETY: Valid PTY slave FD.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    Ok((master, slave))
}

fn handle_attached_client_event(state: &mut InitState, pid: libc::pid_t) {
    let Some(proc_info) = state.attached.get_mut(&pid) else {
        return;
    };
    let mut ctrl_buf = [0u8; 64];
    match recv_msg_with_fds(proc_info.conn.as_fd(), &mut ctrl_buf, 0) {
        Ok((0, _)) | Err(_) => {
            // Client disconnected: SIGHUP now, SIGKILL after 5s.
            // SAFETY: Delivering SIGHUP to child's process group.
            let _ = unsafe { libc::kill(-proc_info.pid, libc::SIGHUP) };
            #[allow(clippy::disallowed_methods)]
            let kill_at = Instant::now() + Duration::from_secs(5);
            proc_info.disconnect_kill_at = Some(kill_at);
        }
        Ok((n, _)) => {
            if let Some(Control::Signal(sig)) = Control::decode(&ctrl_buf[..n]) {
                // SAFETY: Delivering client-requested allowed signal to process group.
                let _ = unsafe { libc::kill(-proc_info.pid, i32::from(sig)) };
            }
        }
    }
}

fn drain_job_output(state: &mut InitState, jid: u16) {
    let Some(job) = state.jobs.get_mut(&jid) else {
        return;
    };
    let Some(pipe_fd) = &job.output_pipe else {
        return;
    };

    let mut chunk = [0u8; 8192];
    let mut eof = false;
    loop {
        // SAFETY: Non-blocking read from job capture pipe.
        let n = unsafe { libc::read(pipe_fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            eof = true;
            break;
        }
        if n == 0 {
            eof = true;
            break;
        }
        let n_usize = usize::try_from(n).unwrap_or(0);
        let n_u64 = n_usize as u64;
        let room = job.limit.saturating_sub(job.captured);
        let kept = n_u64.min(room) as usize;
        if kept > 0
            && let Some(file) = &mut job.output_file
        {
            let _ = file.write_all(&chunk[..kept]);
            let _ = file.flush();
        }
        job.captured += kept as u64;
        job.dropped += n_u64 - (kept as u64);
        job.written += n_u64;
    }

    let jobs_dir = state.jobs_dir.clone();
    flush_job_followers(&jobs_dir, job);
    if eof {
        job.output_pipe = None;
        job.output_file = None;
    }
}

fn flush_job_followers(jobs_dir: &Path, job: &mut JobRecord) {
    let path = jobs_dir.join(job.id.to_string()).join("output");
    job.log_followers.retain_mut(|(fd, offset)| {
        let Ok(mut file) = File::open(&path) else {
            return false;
        };
        if std::io::Seek::seek(&mut file, io::SeekFrom::Start(*offset)).is_err() {
            return false;
        }
        let mut buf = [0u8; 8192];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    // SAFETY: Writing captured bytes to client's output pipe.
                    let written = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), n) };
                    if written <= 0 {
                        return false;
                    }
                    *offset += usize::try_from(written).unwrap_or(0) as u64;
                }
                Err(_) => return false,
            }
        }
        job.done.is_none() || job.output_pipe.is_some()
    });
}

fn reap_children(state: &mut InitState) {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: Non-blocking `waitpid(-1)` reaping any exited child process.
        let pid = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }

        let reply = if libc::WIFEXITED(status) {
            Reply::Exited(libc::WEXITSTATUS(status) as u8)
        } else if libc::WIFSIGNALED(status) {
            let sig = u8::try_from(libc::WTERMSIG(status))
                .unwrap_or(9)
                .clamp(1, 64);
            Reply::Signaled(sig)
        } else {
            Reply::Exited(1)
        };

        if let Some(proc_info) = state.attached.remove(&pid) {
            let final_reply = if proc_info.timed_out {
                Reply::Exited(124)
            } else {
                reply
            };
            let _ = send_reply(proc_info.conn.as_fd(), final_reply, &[]);
        } else if let Some(jid) = state.job_by_pid.remove(&pid) {
            drain_job_output(state, jid);
            let jobs_dir = state.jobs_dir.clone();
            if let Some(job) = state.jobs.get_mut(&jid) {
                let final_reply = if job.timed_out {
                    Reply::Exited(124)
                } else {
                    reply
                };
                job.pid = None;
                job.done = Some(final_reply);
                job.output_pipe = None;
                job.output_file = None;
                flush_job_followers(&jobs_dir, job);
                job.log_followers.clear();

                let status_json = match final_reply {
                    Reply::Exited(code) => json!({
                        "exited": code,
                        "captured": job.captured,
                        "dropped": job.dropped,
                        "written": job.written,
                    }),
                    Reply::Signaled(sig) => json!({
                        "signaled": sig,
                        "captured": job.captured,
                        "dropped": job.dropped,
                        "written": job.written,
                    }),
                    _ => json!({"exited": 1}),
                };
                if let Ok(bytes) = serde_json::to_vec(&status_json) {
                    let _ = atomic_write_file(
                        &jobs_dir.join(jid.to_string()).join("status"),
                        &bytes,
                        0o644,
                    );
                }

                for waiter in job.waiters.drain(..) {
                    let _ = send_reply(waiter.as_fd(), final_reply, &[]);
                }
            }
        }
    }
}

fn handle_jobs_list(state: &InitState, conn: OwnedFd, fds: Vec<OwnedFd>) {
    let Some(out_fd) = fds.into_iter().next() else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };
    let list: Vec<Value> = state
        .jobs
        .values()
        .map(|j| {
            let done = match j.done {
                Some(Reply::Exited(c)) => json!({"exited": c}),
                Some(Reply::Signaled(s)) => json!({"signaled": s}),
                _ => Value::Null,
            };
            json!({
                "id": j.id,
                "running": j.done.is_none(),
                "done": done,
                "limit": j.limit,
                "captured": j.captured,
                "dropped": j.dropped,
                "written": j.written,
            })
        })
        .collect();
    if let Ok(bytes) = serde_json::to_vec(&list) {
        // SAFETY: Writing JSON job listing to client pipe FD.
        let _ = unsafe { libc::write(out_fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
    }
    let _ = send_reply(conn.as_fd(), Reply::Exited(0), &[]);
}

fn handle_sessions_list(state: &InitState, conn: OwnedFd, fds: Vec<OwnedFd>) {
    let Some(out_fd) = fds.into_iter().next() else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };
    let list: Vec<Value> = state
        .attached
        .values()
        .map(|s| {
            json!({
                "sessionId": s.session_id,
                "pid": s.pid,
                "uid": s.uid,
                "gid": s.gid,
                "tty": s.tty,
                "command": s.command,
            })
        })
        .collect();
    if let Ok(bytes) = serde_json::to_vec(&list) {
        // SAFETY: Writing JSON session listing to client pipe FD.
        let _ = unsafe { libc::write(out_fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
    }
    let _ = send_reply(conn.as_fd(), Reply::Exited(0), &[]);
}

fn handle_job_logs(state: &mut InitState, conn: OwnedFd, req: &Value, fds: Vec<OwnedFd>) {
    let Some(out_fd) = fds.into_iter().next() else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    };
    let jid = req.get("job").and_then(Value::as_u64).unwrap_or(0) as u16;
    let follow = req.get("follow").and_then(Value::as_bool).unwrap_or(false);
    let jobs_dir = state.jobs_dir.clone();
    let Some(job) = state.jobs.get_mut(&jid) else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ENOENT as u16), &[]);
        return;
    };

    let mut offset = 0u64;
    if let Ok(mut file) = File::open(jobs_dir.join(jid.to_string()).join("output")) {
        let mut buf = [0u8; 8192];
        while let Ok(n) = file.read(&mut buf) {
            if n == 0 {
                break;
            }
            // SAFETY: Streaming captured output to pipe FD.
            let written = unsafe { libc::write(out_fd.as_raw_fd(), buf.as_ptr().cast(), n) };
            if written <= 0 {
                break;
            }
            offset += usize::try_from(written).unwrap_or(0) as u64;
        }
    }

    if follow && job.done.is_none() {
        job.log_followers.push((out_fd, offset));
        job.waiters.push(conn);
    } else {
        let _ = send_reply(conn.as_fd(), Reply::Exited(0), &[]);
    }
}

fn handle_job_wait(state: &mut InitState, conn: OwnedFd, req: &Value) {
    let jid = req.get("job").and_then(Value::as_u64).unwrap_or(0) as u16;
    let Some(job) = state.jobs.get_mut(&jid) else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ENOENT as u16), &[]);
        return;
    };
    if let Some(done) = job.done {
        let _ = send_reply(conn.as_fd(), done, &[]);
    } else {
        job.waiters.push(conn);
    }
}

fn handle_job_kill(state: &InitState, conn: OwnedFd, req: &Value) {
    let jid = req.get("job").and_then(Value::as_u64).unwrap_or(0) as u16;
    let sig = req.get("signal").and_then(Value::as_u64).unwrap_or(15) as u32;
    if !ALLOWED_SIGNALS.contains(&sig) {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::EINVAL as u16), &[]);
        return;
    }
    let Some(job) = state.jobs.get(&jid) else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ENOENT as u16), &[]);
        return;
    };
    let Some(pid) = job.pid else {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ESRCH as u16), &[]);
        return;
    };
    // SAFETY: Sending allowed POSIX signal to detached job's process group.
    if unsafe { libc::kill(-pid, sig as i32) } != 0 {
        let _ = send_reply(conn.as_fd(), Reply::Failed(libc::ESRCH as u16), &[]);
    } else {
        let _ = send_reply(conn.as_fd(), Reply::Exited(0), &[]);
    }
}

fn send_reply(conn: BorrowedFd<'_>, reply: Reply, fds: &[RawFd]) -> io::Result<()> {
    let encoded = reply.encode();
    let _ = send_msg_with_fds(conn, &encoded, fds)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_cloexec_marks_seqpacket_listener_and_rejects_bad_fd() {
        // Create an AF_UNIX SOCK_SEQPACKET socket without SOCK_CLOEXEC,
        // mirroring an inherited socket-activation descriptor on FD 3.
        // SAFETY: Standard socket(2) call with valid domain/type/protocol.
        let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0) };
        assert!(raw_fd >= 0, "socket(AF_UNIX, SOCK_SEQPACKET) failed");
        // SAFETY: `raw_fd` is a newly created valid socket descriptor.
        let sock = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        verify_seqpacket_listener(sock.as_raw_fd())
            .unwrap_or_else(|e| panic!("valid SOCK_SEQPACKET: {e}"));

        // SAFETY: Querying FD flags on a valid descriptor.
        let before = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_GETFD) };
        assert!(before >= 0);
        assert_eq!(before & libc::FD_CLOEXEC, 0);

        set_cloexec(sock.as_raw_fd()).unwrap_or_else(|e| panic!("set_cloexec failed: {e}"));

        // SAFETY: Querying FD flags on a valid descriptor.
        let after = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_GETFD) };
        assert!(after >= 0);
        assert_ne!(after & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");

        let bad_err = match set_cloexec(-1) {
            Err(err) => err,
            Ok(()) => panic!("invalid FD must fail closed"),
        };
        assert_eq!(bad_err.raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn apply_supplementary_groups_fails_closed_on_setgroups_error() {
        // Linux NGROUPS_MAX is 65536; passing 65537 groups fails with EINVAL
        // even under CAP_SETGID (and with EPERM/EINVAL when unprivileged),
        // without modifying the test process's actual supplementary groups.
        let oversized = vec![0u32; 65_537];
        let err = match apply_supplementary_groups(0, &oversized) {
            Err(err) => err,
            Ok(()) => panic!("oversized setgroups call must fail closed"),
        };
        assert!(
            matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EPERM)),
            "unexpected setgroups errno: {err:?}"
        );
    }
}
