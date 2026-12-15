//! Command and port-dial handoff helper (`aos-sbx-exec`).
//!
//! Never enters a sandbox's mount/PID/user namespaces for `run`: it connects to
//! `Layout.Runtime.execSocket` (`SOCK_SEQPACKET`), passes fresh pipe ends into
//! PID 1, verifies any returned PTY master descriptor via `accept_pty`, and
//! passes the resulting descriptors to the client on file descriptor 3.
//!
//! For `dial`, enters *only* the sandbox's network namespace (`setns(CLONE_NEWNET)`),
//! connects to `127.0.0.1:port` with a 5-second timeout, and passes the
//! connected TCP socket to the client on FD 3.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use aos_sandbox_core::init_proto::{Reply, accept_pty};
use aos_sandbox_core::layout::{Runtime, netns};
use serde_json::Value;

use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::{create_pipe, inspect_descriptor, recv_msg_with_fds, send_msg_with_fds};

const CLIENT_FD: RawFd = 3;

/// Bounded `SO_RCVTIMEO` / `SO_SNDTIMEO` applied to `exec.sock` during the
/// `aos-sbx-exec` <-> guest PID 1 handshake so a stalled or malicious guest
/// cannot pin `aos-sandboxd`'s exclusive per-sandbox lock indefinitely.
const EXEC_SOCK_TIMEOUT: Duration = Duration::from_secs(15);

/// Runs `aos-sbx-exec` (`run` or `dial`).
///
/// # Errors
/// Returns `(exit_code, message)`.
pub fn run_exec_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "run" => cmd_run(parsed.id, &job),
        "dial" => cmd_dial(parsed.id, &job),
        other => Err((2, format!("unknown verb `{other}`"))),
    }
}

fn cmd_run(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let init_sock = connect_seqpacket(&Runtime::ExecSocket.path(id))
        .map_err(|e| (1, format!("connect exec.sock: {e}")))?;

    let action = job.get("do").and_then(Value::as_str).unwrap_or("spawn");
    let tty = job.get("tty").and_then(Value::as_bool).unwrap_or(false);
    let detach = job.get("detach").and_then(Value::as_bool).unwrap_or(false);
    let payload = serde_json::to_vec(job).map_err(|e| (2, format!("encode init req: {e}")))?;

    // SAFETY: FD 3 is the daemon-provided client stream socket.
    let client = unsafe { BorrowedFd::borrow_raw(CLIENT_FD) };

    match action {
        "spawn" if detach => {
            send_msg_with_fds(init_sock.as_fd(), &payload, &[])
                .map_err(|e| (1, format!("send detached spawn: {e}")))?;
            let mut reply_buf = [0u8; 16];
            let (n, _) = recv_msg_with_fds(init_sock.as_fd(), &mut reply_buf, 0)
                .map_err(|e| (1, format!("read detached reply: {e}")))?;
            match Reply::decode(&reply_buf[..n]) {
                Some(Reply::Started(job_id)) => {
                    println!("{}", serde_json::json!({"job": job_id}));
                    Ok(())
                }
                Some(Reply::Failed(errno)) => Err((1, format!("spawn failed: errno {errno}"))),
                _ => Err((1, "invalid reply from sandbox PID 1".to_string())),
            }
        }
        "spawn" if tty => {
            send_msg_with_fds(init_sock.as_fd(), &payload, &[])
                .map_err(|e| (1, format!("send tty spawn: {e}")))?;
            let mut reply_buf = [0u8; 16];
            let (n, fds) = recv_msg_with_fds(init_sock.as_fd(), &mut reply_buf, 1)
                .map_err(|e| (1, format!("read tty reply: {e}")))?;
            if !matches!(Reply::decode(&reply_buf[..n]), Some(Reply::Started(_))) {
                return Err((1, "sandbox PID 1 rejected tty spawn".to_string()));
            }
            let Some(pty_fd) = fds.into_iter().next() else {
                return Err((1, "sandbox PID 1 did not return PTY master".to_string()));
            };
            let desc = inspect_descriptor(pty_fd.as_fd())
                .map_err(|e| (1, format!("inspect PTY descriptor: {e}")))?;
            if !accept_pty(desc) {
                return Err((
                    1,
                    "refused non-PTY file descriptor from sandbox".to_string(),
                ));
            }
            clear_socket_timeouts(init_sock.as_raw_fd())
                .map_err(|e| (1, format!("clear exec.sock timeout before handoff: {e}")))?;
            write_ok_frame_raw(CLIENT_FD).map_err(|e| (1, format!("send exec ok frame: {e}")))?;
            send_msg_with_fds(client, b"T", &[init_sock.as_raw_fd(), pty_fd.as_raw_fd()])
                .map_err(|e| (1, format!("pass PTY FDs to client: {e}")))?;
            Ok(())
        }
        "spawn" => {
            let (in_r, in_w) = create_pipe().map_err(|e| (1, format!("pipe stdin: {e}")))?;
            let (out_r, out_w) = create_pipe().map_err(|e| (1, format!("pipe stdout: {e}")))?;
            let (err_r, err_w) = create_pipe().map_err(|e| (1, format!("pipe stderr: {e}")))?;

            send_msg_with_fds(
                init_sock.as_fd(),
                &payload,
                &[in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
            )
            .map_err(|e| (1, format!("send spawn: {e}")))?;
            drop(in_r);
            drop(out_w);
            drop(err_w);

            let mut reply_buf = [0u8; 16];
            let (n, _) = recv_msg_with_fds(init_sock.as_fd(), &mut reply_buf, 0)
                .map_err(|e| (1, format!("read spawn reply: {e}")))?;
            match Reply::decode(&reply_buf[..n]) {
                Some(Reply::Started(_)) => {
                    clear_socket_timeouts(init_sock.as_raw_fd())
                        .map_err(|e| (1, format!("clear exec.sock timeout before handoff: {e}")))?;
                    write_ok_frame_raw(CLIENT_FD)
                        .map_err(|e| (1, format!("send exec ok frame: {e}")))?;
                    send_msg_with_fds(
                        client,
                        b"P",
                        &[
                            init_sock.as_raw_fd(),
                            in_w.as_raw_fd(),
                            out_r.as_raw_fd(),
                            err_r.as_raw_fd(),
                        ],
                    )
                    .map_err(|e| (1, format!("pass pipe FDs to client: {e}")))?;
                    Ok(())
                }
                Some(Reply::Failed(errno)) => Err((1, format!("spawn failed: errno {errno}"))),
                _ => Err((1, "invalid reply from sandbox PID 1".to_string())),
            }
        }
        "sessions" => {
            use std::io::Read;
            let (out_r, out_w) =
                create_pipe().map_err(|e| (1, format!("pipe sessions out: {e}")))?;
            send_msg_with_fds(init_sock.as_fd(), &payload, &[out_w.as_raw_fd()])
                .map_err(|e| (1, format!("send sessions: {e}")))?;
            drop(out_w);
            let mut reply_buf = [0u8; 16];
            let _ = recv_msg_with_fds(init_sock.as_fd(), &mut reply_buf, 0);
            let mut body = String::new();
            let mut reader = File::from(out_r);
            reader
                .read_to_string(&mut body)
                .map_err(|e| (1, format!("read sessions listing: {e}")))?;
            print!("{body}");
            Ok(())
        }
        "jobs" | "logs" => {
            let (out_r, out_w) = create_pipe().map_err(|e| (1, format!("pipe job out: {e}")))?;
            send_msg_with_fds(init_sock.as_fd(), &payload, &[out_w.as_raw_fd()])
                .map_err(|e| (1, format!("send {action}: {e}")))?;
            drop(out_w);
            clear_socket_timeouts(init_sock.as_raw_fd())
                .map_err(|e| (1, format!("clear exec.sock timeout before handoff: {e}")))?;
            write_ok_frame_raw(CLIENT_FD).map_err(|e| (1, format!("send job ok frame: {e}")))?;
            send_msg_with_fds(client, b"J", &[init_sock.as_raw_fd(), out_r.as_raw_fd()])
                .map_err(|e| (1, format!("pass job pipe to client: {e}")))?;
            Ok(())
        }
        "wait" | "kill" => {
            send_msg_with_fds(init_sock.as_fd(), &payload, &[])
                .map_err(|e| (1, format!("send {action}: {e}")))?;
            clear_socket_timeouts(init_sock.as_raw_fd())
                .map_err(|e| (1, format!("clear exec.sock timeout before handoff: {e}")))?;
            write_ok_frame_raw(CLIENT_FD).map_err(|e| (1, format!("send job ok frame: {e}")))?;
            send_msg_with_fds(client, b"W", &[init_sock.as_raw_fd()])
                .map_err(|e| (1, format!("pass job socket to client: {e}")))?;
            Ok(())
        }
        other => Err((2, format!("unknown init action `{other}`"))),
    }
}

fn cmd_dial(id: u64, job: &Value) -> Result<(), (i32, String)> {
    let port = job
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| (2, "missing or invalid job.port".to_string()))?;

    let ns_path = netns(id);
    let ns_file = File::open(&ns_path).map_err(|e| (1, format!("open netns {ns_path}: {e}")))?;

    // SAFETY: Entering ONLY the sandbox's network namespace to dial 127.0.0.1:port.
    if unsafe { libc::setns(ns_file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err((
            1,
            format!("setns(CLONE_NEWNET): {}", io::Error::last_os_error()),
        ));
    }

    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| (1, format!("connect sandbox 127.0.0.1:{port}: {e}")))?;

    // SAFETY: FD 3 is the daemon-provided client stream socket.
    let client = unsafe { BorrowedFd::borrow_raw(CLIENT_FD) };
    write_ok_frame_raw(CLIENT_FD).map_err(|e| (1, format!("send dial ok frame: {e}")))?;
    send_msg_with_fds(client, b"D", &[stream.as_raw_fd()])
        .map_err(|e| (1, format!("pass dialed socket to client: {e}")))?;
    Ok(())
}

fn write_ok_frame_raw(fd: RawFd) -> io::Result<()> {
    let body = br#"{"result":"ok","version":1}"#;
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::other("frame length overflow"))?
        .to_be_bytes();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len);
    frame.extend_from_slice(body);

    let mut written = 0usize;
    while written < frame.len() {
        // SAFETY: Writing length-prefixed JSON frame to the client Unix socket FD.
        let n = unsafe {
            libc::write(
                fd,
                frame[written..].as_ptr().cast::<libc::c_void>(),
                frame.len() - written,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short write"));
        }
        written += usize::try_from(n).unwrap_or(0);
    }
    Ok(())
}

fn set_socket_timeouts(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_usec: i64::from(timeout.subsec_micros()),
    };
    let len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `tv` is a valid initialized `libc::timeval` readable for `len` bytes.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const tv).cast::<libc::c_void>(),
                len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn clear_socket_timeouts(fd: RawFd) -> io::Result<()> {
    set_socket_timeouts(fd, Duration::ZERO)
}

fn connect_seqpacket(path: &str) -> io::Result<OwnedFd> {
    let cpath = CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket path"))?;
    let bytes = cpath.as_bytes_with_nul();
    // SAFETY: Creating a local `AF_UNIX` `SOCK_SEQPACKET` socket.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Valid new socket FD.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    set_socket_timeouts(owned.as_raw_fd(), EXEC_SOCK_TIMEOUT)?;

    // SAFETY: Zero-initialized `sockaddr_un` populated within `sun_path` bounds.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket path too long",
        ));
    }
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes) {
        *dst = b as libc::c_char;
    }

    let addr_len =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len()) as libc::socklen_t;
    // SAFETY: Valid `sockaddr_un` pointer and exact length.
    if unsafe { libc::connect(owned.as_raw_fd(), (&raw const addr).cast(), addr_len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_sock_timeout(fd: RawFd, opt: libc::c_int) -> libc::timeval {
        // SAFETY: Querying `SO_RCVTIMEO`/`SO_SNDTIMEO` into a zeroed `libc::timeval`.
        let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::timeval>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw mut tv).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0);
        tv
    }

    #[test]
    fn exec_sock_timeouts_bound_stalled_peer_and_clear_on_handoff() {
        let mut sv = [-1i32; 2];
        // SAFETY: Creating a `SOCK_SEQPACKET` socketpair for testing timeouts.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        // SAFETY: Valid socketpair FDs.
        let (a, _b) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        set_socket_timeouts(a.as_raw_fd(), Duration::from_millis(40)).unwrap();
        let rcv = read_sock_timeout(a.as_raw_fd(), libc::SO_RCVTIMEO);
        let snd = read_sock_timeout(a.as_raw_fd(), libc::SO_SNDTIMEO);
        assert!(rcv.tv_sec == 0 && rcv.tv_usec > 0);
        assert!(snd.tv_sec == 0 && snd.tv_usec > 0);

        let mut buf = [0u8; 16];
        let err = recv_msg_with_fds(a.as_fd(), &mut buf, 0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        clear_socket_timeouts(a.as_raw_fd()).unwrap();
        let cleared = read_sock_timeout(a.as_raw_fd(), libc::SO_RCVTIMEO);
        assert_eq!(cleared.tv_sec, 0);
        assert_eq!(cleared.tv_usec, 0);
    }
}
