//! Interactive execution, background jobs, port forwarding, and log/event
//! streaming for `aos-sandbox`.
//!
//! Owns `exec`, `shell`, `job`, `forward` (local TCP listener proxied via the
//! daemon `dial` RPC), `logs`, and `events`, along with raw terminal handling,
//! pipe/PTY I/O pumps, and POSIX signal + `SIGWINCH` forwarding over the init
//! control socket.

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;

use aos_sandbox_core::addr::format_dotted;
use aos_sandbox_core::cli::{Invocation, parse_publish, parse_signal, parse_size};
use aos_sandbox_core::init_proto::{Control, DEFAULT_LIMIT, Reply, exit_status};
use serde_json::{Map, Value, json};

use super::rpc::{CliClient, connect_daemon, flag_value, flag_values, has_flag};
use crate::ipc::{read_json_frame, write_json_frame};
use crate::sys::{create_pipe, recv_msg_with_fds, send_msg_with_fds};

/// Runs a command (`exec`) or interactive login shell (`shell`) inside a sandbox.
pub(super) fn cmd_exec(
    client: &CliClient<'_>,
    inv: &Invocation,
    is_shell: bool,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;

    if has_flag(inv, "start") {
        let status = client.rpc_simple(&json!({"version": 1, "do": "status", "sandbox": id}))?;
        let status_code = client.check_reply(&status)?;
        if status_code != 0 {
            return Ok(status_code);
        }
        if status.get("phase").and_then(Value::as_str) == Some("stopped") {
            let started = client
                .rpc_simple(&json!({"version": 1, "do": "start", "sandbox": id, "secrets": {}}))?;
            let start_code = client.check_reply(&started)?;
            if start_code != 0 {
                return Ok(start_code);
            }
        }
    }

    let detach = !is_shell && has_flag(inv, "detach");
    let no_tty = has_flag(inv, "no-tty");
    let tty = if detach || no_tty {
        false
    } else if is_shell || has_flag(inv, "tty") {
        true
    } else {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    };

    let argv = if is_shell {
        vec!["/bin/sh".to_string(), "-i".to_string()]
    } else if let Some(shell_cmd) = flag_value(inv, "shell") {
        if !inv.rest.is_empty() {
            return Err((
                2,
                "cannot pass both --shell and trailing command".to_string(),
            ));
        }
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            shell_cmd.to_string(),
        ]
    } else if inv.rest.is_empty() {
        return Err((2, "missing command to execute".to_string()));
    } else {
        inv.rest.clone()
    };

    let env: Vec<Value> = flag_values(inv, "env")
        .into_iter()
        .filter_map(|raw| raw.split_once('='))
        .map(|(k, v)| json!({"name": k, "value": v}))
        .collect();
    let limit = flag_value(inv, "output-limit")
        .and_then(parse_size)
        .unwrap_or(DEFAULT_LIMIT);

    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!("exec"));
    req.insert("sandbox".to_string(), json!(id));
    req.insert("argv".to_string(), json!(argv));
    req.insert("env".to_string(), json!(env));
    req.insert("tty".to_string(), json!(tty));
    req.insert("detach".to_string(), json!(detach));
    req.insert("limit".to_string(), json!(limit));
    if is_shell {
        req.insert("login_shell".to_string(), json!(true));
    }
    if let Some(t) = flag_value(inv, "timeout").and_then(|s| s.parse::<u64>().ok()) {
        req.insert("timeout".to_string(), json!(t));
    }
    if let Some(sl) = flag_value(inv, "stdout-limit").and_then(parse_size) {
        req.insert("stdout_limit".to_string(), json!(sl));
    }
    if let Some(el) = flag_value(inv, "stderr-limit").and_then(parse_size) {
        req.insert("stderr_limit".to_string(), json!(el));
    }
    if let Some(raw_user) = flag_value(inv, "user") {
        if let Ok(u) = raw_user.parse::<u32>() {
            req.insert("user".to_string(), json!(u));
        } else {
            req.insert("user_name".to_string(), json!(raw_user));
        }
    }
    if let Some(raw_group) = flag_value(inv, "group") {
        if let Ok(g) = raw_group.parse::<u32>() {
            req.insert("group".to_string(), json!(g));
        } else {
            req.insert("group_name".to_string(), json!(raw_group));
        }
    }
    if let Some(wd) = flag_value(inv, "workdir") {
        req.insert("workdir".to_string(), json!(wd));
    }
    if let Ok(term) = std::env::var("TERM") {
        req.insert("term".to_string(), json!(term));
    }
    if tty && let Some((rows, cols)) = query_terminal_size() {
        req.insert("rows".to_string(), json!(rows));
        req.insert("cols".to_string(), json!(cols));
    }

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &Value::Object(req))
        .map_err(|e| (125, format!("send exec: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (125, format!("read exec reply: {e}")))?;
    if reply.get("result").and_then(Value::as_str) != Some("ok") {
        let _ = client.check_reply(&reply);
        if reply.get("result").and_then(Value::as_str) == Some("rejected")
            && reply.get("phase").and_then(Value::as_str) == Some("stopped")
            && !has_flag(inv, "start")
        {
            eprintln!(
                "hint: sandbox `{}` is stopped; run `{} start {}` or pass `--start`",
                inv.args[0], client.program, inv.args[0]
            );
        }
        return Ok(125);
    }

    if detach {
        if let Some(job_id) = reply.get("job").and_then(Value::as_u64) {
            println!("{job_id}");
        }
        return Ok(0);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 4)
        .map_err(|e| (255, format!("receive exec descriptors: {e}")))?;
    if n == 0 {
        return Ok(255);
    }

    if marker[0] == b'T' {
        let mut iter = fds.into_iter();
        let (Some(ctrl_sock), Some(pty_fd)) = (iter.next(), iter.next()) else {
            return Ok(255);
        };
        Ok(pump_pty(ctrl_sock, pty_fd, has_flag(inv, "no-stdin")))
    } else if marker[0] == b'P' {
        let mut iter = fds.into_iter();
        let (Some(ctrl_sock), Some(in_w), Some(out_r), Some(err_r)) =
            (iter.next(), iter.next(), iter.next(), iter.next())
        else {
            return Ok(255);
        };
        Ok(pump_pipes(
            ctrl_sock,
            in_w,
            out_r,
            err_r,
            has_flag(inv, "no-stdin"),
        ))
    } else {
        Ok(255)
    }
}

/// Manages detached sandbox jobs (`list`, `logs`, `wait`, `kill`).
pub(super) fn cmd_job(
    client: &CliClient<'_>,
    inv: &Invocation,
    sub: &str,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let (job_id, action) = match sub {
        "list" => (0u64, json!("list")),
        "logs" => (
            inv.args[1]
                .parse::<u64>()
                .map_err(|_| (2, "bad job id".to_string()))?,
            json!("logs"),
        ),
        "wait" => (
            inv.args[1]
                .parse::<u64>()
                .map_err(|_| (2, "bad job id".to_string()))?,
            json!("wait"),
        ),
        "kill" => {
            let sig = flag_value(inv, "signal")
                .and_then(parse_signal)
                .unwrap_or(15);
            (
                inv.args[1]
                    .parse::<u64>()
                    .map_err(|_| (2, "bad job id".to_string()))?,
                json!({"kill": sig}),
            )
        }
        _ => return Err((2, format!("unknown job subcommand `{sub}`"))),
    };

    let req = json!({
        "version": 1,
        "do": "job",
        "sandbox": id,
        "job": job_id,
        "action": action,
        "follow": has_flag(inv, "follow"),
    });

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &req).map_err(|e| (1, format!("send job: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read job reply: {e}")))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }

    let mut marker = [0u8; 8];
    let (n, fds) = recv_msg_with_fds(stream.as_fd(), &mut marker, 2)
        .map_err(|e| (1, format!("receive job descriptors: {e}")))?;
    if n == 0 {
        return Ok(255);
    }

    let mut iter = fds.into_iter();
    let Some(ctrl_sock) = iter.next() else {
        return Ok(255);
    };
    if let Some(out_r) = iter.next() {
        let mut r = File::from(out_r);
        if sub == "list" && !client.json {
            let mut raw = String::new();
            let _ = r.read_to_string(&mut raw);
            if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
                for item in items {
                    let jid = item["id"].as_u64().unwrap_or(0);
                    let state = item["state"].as_str().unwrap_or("unknown");
                    let written = item["written"].as_u64().unwrap_or(0);
                    let dropped = item["dropped"].as_u64().unwrap_or(0);
                    println!("{jid}\t{state}\twritten={written}\tdropped={dropped}");
                }
            } else {
                let _ = io::stdout().write_all(raw.as_bytes());
                let _ = io::stdout().flush();
            }
        } else {
            let _ = io::copy(&mut r, &mut io::stdout());
            let _ = io::stdout().flush();
        }
    }

    let mut reply_buf = [0u8; 16];
    let decoded = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((m, _)) if m > 0 => Reply::decode(&reply_buf[..m]),
        _ => None,
    };
    Ok(i32::from(exit_status(decoded)))
}

/// Binds a local TCP listener and forwards accepted connections into the
/// sandbox via the daemon's `dial` RPC.
pub(super) fn cmd_forward(client: &CliClient<'_>, inv: &Invocation) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let pub_spec = parse_publish(&inv.args[1])
        .ok_or_else(|| (2, format!("invalid port forward `{}`", inv.args[1])))?;
    let bind_addr = format!(
        "{}:{}",
        format_dotted(pub_spec.host_address),
        pub_spec.host_port
    );
    let listener =
        TcpListener::bind(&bind_addr).map_err(|e| (1, format!("bind {bind_addr}: {e}")))?;

    for incoming in listener.incoming() {
        let Ok(mut client_tcp) = incoming else {
            continue;
        };
        let sock = client.sock_path.to_path_buf();
        let target_port = pub_spec.sandbox_port;
        thread::spawn(move || {
            let Ok(mut daemon) = connect_daemon(&sock) else {
                return;
            };
            let req = json!({"version": 1, "do": "dial", "sandbox": id, "port": target_port});
            if write_json_frame(&mut daemon, &req).is_err() {
                return;
            }
            let Ok(reply) = read_json_frame(&mut daemon) else {
                return;
            };
            if reply.get("result").and_then(Value::as_str) != Some("ok") {
                return;
            }
            let mut marker = [0u8; 8];
            let Ok((n, fds)) = recv_msg_with_fds(daemon.as_fd(), &mut marker, 1) else {
                return;
            };
            if n == 0 || marker[0] != b'D' {
                return;
            }
            let Some(fd) = fds.into_iter().next() else {
                return;
            };
            let mut remote_tcp = TcpStream::from(fd);
            let Ok(mut c_read) = client_tcp.try_clone() else {
                return;
            };
            let Ok(mut r_write) = remote_tcp.try_clone() else {
                return;
            };
            let h = thread::spawn(move || {
                let _ = io::copy(&mut c_read, &mut r_write);
                let _ = r_write.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut remote_tcp, &mut client_tcp);
            let _ = client_tcp.shutdown(Shutdown::Write);
            let _ = h.join();
        });
    }
    Ok(0)
}

/// Streams sandbox console `logs` or trusted audit `events` to stdout.
pub(super) fn cmd_logs_or_events(
    client: &CliClient<'_>,
    inv: &Invocation,
) -> Result<i32, (i32, String)> {
    let id = client.resolve_sandbox_id(&inv.args[0])?;
    let mut req = Map::new();
    req.insert("version".to_string(), json!(1));
    req.insert("do".to_string(), json!(inv.command.sends));
    req.insert("sandbox".to_string(), json!(id));
    if let Some(lines) = flag_value(inv, "lines").and_then(|s| s.parse::<u64>().ok()) {
        req.insert("lines".to_string(), json!(lines));
    }
    if let Some(since) = flag_value(inv, "since") {
        req.insert("since".to_string(), json!(since));
    }
    if let Some(cursor) = flag_value(inv, "resume-after") {
        req.insert("resume_after".to_string(), json!(cursor));
    }
    req.insert("follow".to_string(), json!(has_flag(inv, "follow")));
    req.insert("audit_only".to_string(), json!(has_flag(inv, "audit-only")));
    req.insert("json".to_string(), json!(client.json));
    req.insert("json_lines".to_string(), json!(has_flag(inv, "json-lines")));

    let mut stream = client.connect()?;
    write_json_frame(&mut stream, &Value::Object(req))
        .map_err(|e| (1, format!("send request: {e}")))?;
    let reply = read_json_frame(&mut stream).map_err(|e| (1, format!("read reply: {e}")))?;
    let code = client.check_reply(&reply)?;
    if code != 0 {
        return Ok(code);
    }
    let _ = io::copy(&mut stream, &mut io::stdout());
    Ok(0)
}

static SIGNAL_PIPE_W: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_forwarded_signal(sig: libc::c_int) {
    let fd = SIGNAL_PIPE_W.load(Ordering::Relaxed);
    if fd >= 0 && (1..=255).contains(&sig) {
        let byte = sig as u8;
        // SAFETY: Async-signal-safe 1-byte write to non-blocking self-pipe.
        let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
    }
}

struct SignalForwarderGuard {
    saved: Vec<(libc::c_int, libc::sigaction)>,
    pipe_w: Option<OwnedFd>,
    worker: Option<thread::JoinHandle<()>>,
}

impl SignalForwarderGuard {
    fn start(ctrl_fd: RawFd, pty_fd: Option<RawFd>) -> Option<Self> {
        let (r_fd, w_fd) = create_pipe().ok()?;
        // SAFETY: Making signal self-pipe write end nonblocking so signal handler never blocks.
        unsafe {
            let flags = libc::fcntl(w_fd.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(w_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        SIGNAL_PIPE_W.store(w_fd.as_raw_fd(), Ordering::SeqCst);

        let mut signals = vec![
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGUSR1,
            libc::SIGUSR2,
        ];
        if pty_fd.is_some() {
            signals.push(libc::SIGWINCH);
        }

        let mut saved = Vec::with_capacity(signals.len());
        for sig in signals {
            // SAFETY: Zero-initialized `sigaction` with async-signal-safe handler.
            let mut new_act: libc::sigaction = unsafe { std::mem::zeroed() };
            new_act.sa_sigaction = handle_forwarded_signal as *const () as usize;
            new_act.sa_flags = libc::SA_RESTART;
            // SAFETY: Installing signal handler and saving previous disposition.
            let mut old_act: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &raw const new_act, &raw mut old_act) } == 0 {
                saved.push((sig, old_act));
            }
        }

        let worker = thread::spawn(move || {
            let mut reader = File::from(r_fd);
            let mut byte = [0u8; 1];
            while reader.read_exact(&mut byte).is_ok() {
                let sig = i32::from(byte[0]);
                if sig == libc::SIGWINCH {
                    if let Some(pfd) = pty_fd
                        && let Some((rows, cols)) = query_terminal_size()
                    {
                        let ws = libc::winsize {
                            ws_row: rows,
                            ws_col: cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        };
                        // SAFETY: Forwarding terminal resize via `TIOCSWINSZ` to open PTY master.
                        let _ = unsafe { libc::ioctl(pfd, libc::TIOCSWINSZ, &raw const ws) };
                    }
                } else {
                    let frame = Control::Signal(byte[0]).encode();
                    // SAFETY: `ctrl_fd` stays open while `SignalForwarderGuard` is alive.
                    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(ctrl_fd) };
                    let _ = send_msg_with_fds(borrowed, &frame, &[]);
                }
            }
        });

        Some(Self {
            saved,
            pipe_w: Some(w_fd),
            worker: Some(worker),
        })
    }
}

impl Drop for SignalForwarderGuard {
    fn drop(&mut self) {
        SIGNAL_PIPE_W.store(-1, Ordering::SeqCst);
        for (sig, old_act) in &self.saved {
            // SAFETY: Restoring previous signal handler disposition.
            let _ = unsafe { libc::sigaction(*sig, old_act, std::ptr::null_mut()) };
        }
        // Close write end first so the signal-watcher thread observes EOF and exits
        // before `ctrl_sock` or `pty_fd` are closed by the caller.
        drop(self.pipe_w.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn query_terminal_size() -> Option<(u16, u16)> {
    for fd in [io::stdout().as_raw_fd(), io::stdin().as_raw_fd()] {
        // SAFETY: Querying terminal window size via `TIOCGWINSZ`.
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) } == 0
            && ws.ws_row > 0
            && ws.ws_col > 0
        {
            return Some((ws.ws_row, ws.ws_col));
        }
    }
    None
}

fn pump_pipes(
    ctrl_sock: OwnedFd,
    in_w: OwnedFd,
    out_r: OwnedFd,
    err_r: OwnedFd,
    no_stdin: bool,
) -> i32 {
    let _sig_guard = SignalForwarderGuard::start(ctrl_sock.as_raw_fd(), None);

    if !no_stdin {
        thread::spawn(move || {
            let mut w = File::from(in_w);
            let _ = io::copy(&mut io::stdin(), &mut w);
        });
    } else {
        drop(in_w);
    }

    let out_handle = thread::spawn(move || {
        let mut r = File::from(out_r);
        let _ = io::copy(&mut r, &mut io::stdout());
        let _ = io::stdout().flush();
    });
    let err_handle = thread::spawn(move || {
        let mut r = File::from(err_r);
        let _ = io::copy(&mut r, &mut io::stderr());
        let _ = io::stderr().flush();
    });

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((n, _)) if n > 0 => Reply::decode(&reply_buf[..n]),
        _ => None,
    };

    drop(_sig_guard);
    let _ = out_handle.join();
    let _ = err_handle.join();
    i32::from(exit_status(last_reply))
}

fn pump_pty(ctrl_sock: OwnedFd, pty_fd: OwnedFd, no_stdin: bool) -> i32 {
    let raw_guard = RawTerminalGuard::enter();
    let pty_read = match pty_fd.try_clone() {
        Ok(fd) => fd,
        Err(_) => return 255,
    };
    let _sig_guard = SignalForwarderGuard::start(ctrl_sock.as_raw_fd(), Some(pty_read.as_raw_fd()));

    if !no_stdin {
        thread::spawn(move || {
            let mut w = File::from(pty_fd);
            let mut buf = [0u8; 1024];
            let mut stdin = io::stdin();
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 || w.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    } else {
        drop(pty_fd);
    }

    let out_handle = thread::spawn(move || {
        let mut r = File::from(pty_read);
        let mut buf = [0u8; 4096];
        let mut stdout = io::stdout();
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 || stdout.write_all(&buf[..n]).is_err() {
                break;
            }
            let _ = stdout.flush();
        }
    });

    let mut reply_buf = [0u8; 16];
    let last_reply = match recv_msg_with_fds(ctrl_sock.as_fd(), &mut reply_buf, 0) {
        Ok((n, _)) if n > 0 => Reply::decode(&reply_buf[..n]),
        _ => None,
    };

    drop(_sig_guard);
    let _ = out_handle.join();
    drop(raw_guard);
    i32::from(exit_status(last_reply))
}

struct RawTerminalGuard {
    saved: Option<rustix::termios::Termios>,
}

impl RawTerminalGuard {
    fn enter() -> Self {
        let stdin = io::stdin();
        if !stdin.is_terminal() {
            return Self { saved: None };
        }
        let Ok(orig) = rustix::termios::tcgetattr(stdin.as_fd()) else {
            return Self { saved: None };
        };
        let mut raw = orig.clone();
        raw.make_raw();
        let _ =
            rustix::termios::tcsetattr(stdin.as_fd(), rustix::termios::OptionalActions::Now, &raw);
        Self { saved: Some(orig) }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = &self.saved {
            let stdin = io::stdin();
            let _ = rustix::termios::tcsetattr(
                stdin.as_fd(),
                rustix::termios::OptionalActions::Now,
                orig,
            );
        }
    }
}
