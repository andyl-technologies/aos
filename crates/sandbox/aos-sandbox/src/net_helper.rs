//! Network namespace, veth link, nftables firewall, and conntrack helper (`aos-sbx-net`).
//!
//! Stateless and idempotent: every verb takes `--id=ID` and reads its JSON job
//! from standard input. Enforces the ordering invariants proved in `Sandbox.Net`:
//!
//! - `up`: installs the nftables chains (`NetStep::Install`) **before** creating
//!   the veth pair (`NetStep::CreateLink`), so a sandbox interface never exists
//!   without its default-deny filter attached.
//! - `rules`: replaces the nftables chains atomically via `nft -f -`, then
//!   flushes active conntrack flows for the sandbox's IPv4 address so revoked
//!   connections terminate immediately.
//! - `down`: deletes the veth link (`NetStep::DeleteLink`), unmounts and removes
//!   the persistent netns file, clears conntrack flows (`NetStep::ClearFlows`),
//!   and removes the nftables chains (`NetStep::RemoveChain`).

use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aos_sandbox_core::addr::parse_dotted;
use aos_sandbox_core::confine::GUEST_SYSCTLS;
use aos_sandbox_core::layout::{interface, netns};
use serde_json::Value;

use crate::rootfs::{parse_helper_args, read_stdin_json};
use crate::sys::create_pipe;

/// Parsed job payload for `aos-sbx-net up`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetUpJob {
    /// Sandbox IPv4 address in dotted-quad notation.
    pub address: String,
    /// Host gateway IPv4 address in dotted-quad notation.
    pub gateway: String,
    /// Atomic `nft -f -` lines rendered by `aos_sandbox_core::firewall::install`.
    pub script: Vec<String>,
    /// When `true`, skip veth/nftables and create a fast loopback-only empty netns.
    pub offline: bool,
}

/// Parsed job payload for `aos-sbx-net rules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRulesJob {
    /// Sandbox IPv4 address in dotted-quad notation.
    pub address: String,
    /// Atomic `nft -f -` lines rendered by `aos_sandbox_core::firewall::install`.
    pub script: Vec<String>,
}

/// Parsed job payload for `aos-sbx-net down`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDownJob {
    /// Optional sandbox IPv4 address to flush from conntrack.
    pub address: Option<String>,
    /// Optional `nft -f -` lines rendered by `aos_sandbox_core::firewall::remove`.
    pub script: Vec<String>,
}

/// Runs the `aos-sbx-net` CLI helper.
///
/// # Errors
/// Returns `(exit_code, message)` where exit code `2` indicates a malformed
/// invocation or JSON job and `1` indicates an OS/networking failure.
pub fn run_net_helper(args: &[String]) -> Result<(), (i32, String)> {
    let parsed = parse_helper_args(args)?;
    let job = read_stdin_json()?;

    match parsed.verb.as_str() {
        "up" => {
            let up = parse_net_up_job(&job)?;
            cmd_up(parsed.id, &up)
        }
        "rules" => {
            let rules = parse_net_rules_job(&job)?;
            cmd_rules(&rules)
        }
        "down" => {
            let down = parse_net_down_job(&job)?;
            cmd_down(parsed.id, &down)
        }
        unknown => Err((2, format!("unknown verb `{unknown}`"))),
    }
}

/// Parses and validates a JSON job for `aos-sbx-net up`.
///
/// # Errors
/// Returns `(2, message)` if required fields are missing or malformed.
pub fn parse_net_up_job(job: &Value) -> Result<NetUpJob, (i32, String)> {
    let offline = match job.get("offline") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err((2, "job.offline must be a boolean".to_string())),
    };
    if offline {
        return Ok(NetUpJob {
            address: String::new(),
            gateway: String::new(),
            script: Vec::new(),
            offline: true,
        });
    }
    let address = parse_required_ipv4(job, "address")?;
    let gateway = parse_required_ipv4(job, "gateway")?;
    let script = parse_required_script(job)?;
    Ok(NetUpJob {
        address,
        gateway,
        script,
        offline: false,
    })
}

/// Parses and validates a JSON job for `aos-sbx-net rules`.
///
/// # Errors
/// Returns `(2, message)` if required fields are missing or malformed.
pub fn parse_net_rules_job(job: &Value) -> Result<NetRulesJob, (i32, String)> {
    let address = parse_required_ipv4(job, "address")?;
    let script = parse_required_script(job)?;
    Ok(NetRulesJob { address, script })
}

/// Parses a JSON job for `aos-sbx-net down`.
///
/// Startup orphan cleanup may send `{}` without `address` or `script`; both
/// fields are therefore optional, though present fields are still validated.
///
/// # Errors
/// Returns `(2, message)` if an optional field is present with an invalid type or address.
pub fn parse_net_down_job(job: &Value) -> Result<NetDownJob, (i32, String)> {
    let address = match job.get("address") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw)) => {
            if parse_dotted(raw).is_none() {
                return Err((2, format!("invalid IPv4 address `{raw}` in job.address")));
            }
            Some(raw.clone())
        }
        Some(_) => return Err((2, "job.address must be a string".to_string())),
    };

    let script = match job.get("script") {
        None | Some(Value::Null) => Vec::new(),
        Some(val) => parse_script_value(val)?,
    };

    Ok(NetDownJob { address, script })
}

/// Joins nftables script lines into a newline-terminated transaction buffer.
#[must_use]
pub fn format_nft_script(lines: &[String]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Returns whether a non-zero `conntrack -D` stderr message indicates zero matching flows.
#[must_use]
pub fn is_conntrack_empty_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("0 flow entries have been deleted")
        || lower.contains("no such file or directory")
        || lower.contains("not found")
}

fn parse_required_ipv4(job: &Value, field: &str) -> Result<String, (i32, String)> {
    let raw = job
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| (2, format!("missing job.{field}")))?;
    if parse_dotted(raw).is_none() {
        return Err((2, format!("invalid IPv4 address `{raw}` in job.{field}")));
    }
    Ok(raw.to_string())
}

fn parse_required_script(job: &Value) -> Result<Vec<String>, (i32, String)> {
    let val = job
        .get("script")
        .ok_or_else(|| (2, "missing job.script".to_string()))?;
    let lines = parse_script_value(val)?;
    if lines.is_empty() {
        return Err((2, "job.script must not be empty".to_string()));
    }
    Ok(lines)
}

fn parse_script_value(val: &Value) -> Result<Vec<String>, (i32, String)> {
    let arr = val
        .as_array()
        .ok_or_else(|| (2, "job.script must be an array of strings".to_string()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let line = item
            .as_str()
            .ok_or_else(|| (2, "job.script entries must be strings".to_string()))?;
        out.push(line.to_string());
    }
    Ok(out)
}

fn cmd_up(id: u64, job: &NetUpJob) -> Result<(), (i32, String)> {
    let ns_path = PathBuf::from(netns(id));
    if job.offline {
        cleanup_netns_mount(&ns_path);
        if let Some(parent) = ns_path.parent() {
            fs::create_dir_all(parent).map_err(|e| (1, format!("create netns dir: {e}")))?;
        }
        File::create(&ns_path).map_err(|e| (1, format!("create netns file: {e}")))?;
        if let Err(err) = create_offline_loopback_netns(&ns_path) {
            cleanup_netns_mount(&ns_path);
            return Err(err);
        }
        return Ok(());
    }

    // Net.lean invariant: install the firewall chains BEFORE creating the link.
    apply_nft_script(&job.script)?;

    let host_if = interface(id);

    // Clean any stale interface or netns bind mount from an interrupted run.
    let _ = run_ip(&["link", "del", &host_if]);
    cleanup_netns_mount(&ns_path);

    if let Some(parent) = ns_path.parent() {
        fs::create_dir_all(parent).map_err(|e| (1, format!("create netns dir: {e}")))?;
    }
    File::create(&ns_path).map_err(|e| (1, format!("create netns file: {e}")))?;

    if let Err(err) = create_netns_and_veth(&host_if, &ns_path, &job.address, &job.gateway) {
        let _ = run_ip(&["link", "del", &host_if]);
        cleanup_netns_mount(&ns_path);
        return Err(err);
    }

    // Configure host side of the point-to-point /32 veth pair.
    if let Err(err) = configure_host_veth(&host_if, &job.address, &job.gateway) {
        let _ = run_ip(&["link", "del", &host_if]);
        cleanup_netns_mount(&ns_path);
        return Err(err);
    }

    Ok(())
}

fn cmd_rules(job: &NetRulesJob) -> Result<(), (i32, String)> {
    apply_nft_script(&job.script)?;
    flush_conntrack(&job.address)?;
    Ok(())
}

fn cmd_down(id: u64, job: &NetDownJob) -> Result<(), (i32, String)> {
    let host_if = interface(id);
    let ns_path = PathBuf::from(netns(id));

    // Net.lean order: DeleteLink -> ClearFlows -> RemoveChain.
    let _ = run_ip(&["link", "del", &host_if]);
    cleanup_netns_mount(&ns_path);

    if let Some(address) = &job.address {
        flush_conntrack(address)?;
    }
    if !job.script.is_empty() {
        apply_nft_script(&job.script)?;
    }
    Ok(())
}

/// Creates an isolated loopback-only empty network namespace in <1 ms without
/// veth links, `nftables`, or `ip(8)` subprocesses.
fn create_offline_loopback_netns(ns_path: &Path) -> Result<(), (i32, String)> {
    let (ready_r, ready_w) =
        create_pipe().map_err(|e| (1, format!("create offline netns ready pipe: {e}")))?;
    let (go_r, go_w) =
        create_pipe().map_err(|e| (1, format!("create offline netns go pipe: {e}")))?;

    // SAFETY: Forking a short-lived single-threaded helper child to unshare
    // `CLONE_NEWNET`, apply guest sysctls, and bring `lo` UP via `SIOCSIFFLAGS`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err((
            1,
            format!("fork offline netns helper: {}", io::Error::last_os_error()),
        ));
    }

    if pid == 0 {
        drop(ready_r);
        drop(go_w);
        let code = child_configure_offline_netns(ready_w.as_raw_fd(), go_r.as_raw_fd());
        // SAFETY: Child exits directly without unwinding into parent state.
        unsafe { libc::_exit(code) };
    }

    drop(ready_w);
    drop(go_r);

    let mut ready_byte = 1u8;
    // SAFETY: Reading single readiness byte from child pipe.
    let n = unsafe { libc::read(ready_r.as_raw_fd(), (&raw mut ready_byte).cast(), 1) };
    if n != 1 || ready_byte != 0 {
        signal_child_and_reap(pid, go_w.as_raw_fd(), 1);
        return Err((
            1,
            "child failed to unshare(CLONE_NEWNET) for offline netns".to_string(),
        ));
    }

    let proc_ns = format!("/proc/{pid}/ns/net");
    if let Err(err) = bind_mount_netns(&proc_ns, ns_path) {
        signal_child_and_reap(pid, go_w.as_raw_fd(), 1);
        return Err((1, format!("bind-mount offline netns: {err}")));
    }

    let go_byte = 0u8;
    // SAFETY: Releasing child after `/proc/<pid>/ns/net` is pinned by bind mount.
    let _ = unsafe { libc::write(go_w.as_raw_fd(), (&raw const go_byte).cast(), 1) };
    drop(go_w);

    let mut status = 0;
    // SAFETY: Reaping child helper process.
    if unsafe { libc::waitpid(pid, &raw mut status, 0) } < 0 {
        return Err((
            1,
            format!(
                "waitpid offline netns child: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err((
            1,
            format!(
                "offline netns configuration failed (status {})",
                libc::WEXITSTATUS(status)
            ),
        ));
    }
    Ok(())
}

fn child_configure_offline_netns(ready_w: i32, go_r: i32) -> i32 {
    // SAFETY: Creating an empty isolated network namespace.
    let unshare_rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    let ready: u8 = if unshare_rc == 0 { 0 } else { 1 };
    // SAFETY: Signaling parent after `unshare`.
    let _ = unsafe { libc::write(ready_w, (&raw const ready).cast(), 1) };
    if unshare_rc != 0 {
        return 1;
    }

    let mut go = 1u8;
    // SAFETY: Waiting for parent to bind-mount netns.
    let n = unsafe { libc::read(go_r, (&raw mut go).cast(), 1) };
    if n != 1 || go != 0 {
        return 1;
    }

    for (key, value) in GUEST_SYSCTLS {
        let sysctl_path = format!("/proc/sys/{}", key.replace('.', "/"));
        if let Err(err) = fs::write(&sysctl_path, format!("{value}\n")) {
            let _ = writeln!(io::stderr(), "write {sysctl_path}: {err}");
            return 1;
        }
    }

    if let Err(err) = bring_up_loopback_ioctl() {
        // Fall back to `ip link set lo up` if direct ioctl is unavailable.
        if let Err((_, msg)) = run_ip(&["link", "set", "lo", "up"]) {
            let _ = writeln!(io::stderr(), "bring up lo: {err}; fallback: {msg}");
            return 1;
        }
    }
    0
}

fn bring_up_loopback_ioctl() -> io::Result<()> {
    // SAFETY: Opening an AF_INET SOCK_DGRAM control socket and invoking
    // `SIOCGIFFLAGS`/`SIOCSIFFLAGS` on `lo` inside the freshly unshared netns.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        if libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &raw mut ifr) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &raw mut ifr) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        libc::close(fd);
    }
    Ok(())
}

fn create_netns_and_veth(
    host_if: &str,
    ns_path: &Path,
    address: &str,
    gateway: &str,
) -> Result<(), (i32, String)> {
    let (ready_r, ready_w) =
        create_pipe().map_err(|e| (1, format!("create netns ready pipe: {e}")))?;
    let (go_r, go_w) = create_pipe().map_err(|e| (1, format!("create netns go pipe: {e}")))?;

    // SAFETY: Forking a short-lived single-threaded helper child to unshare
    // `CLONE_NEWNET` and configure `lo`, `host0`, routes, and guest sysctls.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err((
            1,
            format!("fork netns helper: {}", io::Error::last_os_error()),
        ));
    }

    if pid == 0 {
        drop(ready_r);
        drop(go_w);
        // SAFETY: Child exits directly via `_exit` without returning into parent state.
        let code = child_configure_netns(ready_w.as_raw_fd(), go_r.as_raw_fd(), address, gateway);
        unsafe { libc::_exit(code) };
    }

    drop(ready_w);
    drop(go_r);

    let mut ready_byte = 1u8;
    // SAFETY: Reading single readiness byte from child pipe.
    let n = unsafe { libc::read(ready_r.as_raw_fd(), (&raw mut ready_byte).cast(), 1) };
    if n != 1 || ready_byte != 0 {
        signal_child_and_reap(pid, go_w.as_raw_fd(), 1);
        return Err((1, "child failed to unshare(CLONE_NEWNET)".to_string()));
    }

    let proc_ns = format!("/proc/{pid}/ns/net");
    if let Err(err) = bind_mount_netns(&proc_ns, ns_path) {
        signal_child_and_reap(pid, go_w.as_raw_fd(), 1);
        return Err((1, format!("bind-mount netns: {err}")));
    }

    let pid_str = pid.to_string();
    if let Err(err) = run_ip(&[
        "link", "add", host_if, "type", "veth", "peer", "name", "host0", "netns", &pid_str,
    ]) {
        signal_child_and_reap(pid, go_w.as_raw_fd(), 1);
        return Err(err);
    }

    let go_byte = 0u8;
    // SAFETY: Writing single go-ahead byte to child pipe.
    let _ = unsafe { libc::write(go_w.as_raw_fd(), (&raw const go_byte).cast(), 1) };
    drop(go_w);

    let mut status = 0;
    // SAFETY: Waiting for child netns configurator to finish.
    if unsafe { libc::waitpid(pid, &raw mut status, 0) } < 0 {
        return Err((
            1,
            format!("waitpid netns child: {}", io::Error::last_os_error()),
        ));
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err((
            1,
            format!(
                "guest netns configuration failed (status {})",
                libc::WEXITSTATUS(status)
            ),
        ));
    }

    Ok(())
}

fn child_configure_netns(ready_w: i32, go_r: i32, address: &str, gateway: &str) -> i32 {
    // SAFETY: Creating a fresh network namespace for this sandbox.
    let unshare_rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    let ready: u8 = if unshare_rc == 0 { 0 } else { 1 };
    // SAFETY: Signaling parent after `unshare`.
    let _ = unsafe { libc::write(ready_w, (&raw const ready).cast(), 1) };
    if unshare_rc != 0 {
        return 1;
    }

    let mut go = 1u8;
    // SAFETY: Waiting for parent to bind-mount netns and move `host0` in.
    let n = unsafe { libc::read(go_r, (&raw mut go).cast(), 1) };
    if n != 1 || go != 0 {
        return 1;
    }

    for (key, value) in GUEST_SYSCTLS {
        let sysctl_path = format!("/proc/sys/{}", key.replace('.', "/"));
        if let Err(err) = fs::write(&sysctl_path, format!("{value}\n")) {
            let _ = writeln!(io::stderr(), "write {sysctl_path}: {err}");
            return 1;
        }
    }

    let addr_cidr = format!("{address}/32");
    let gw_cidr = format!("{gateway}/32");

    if let Err((_, msg)) = run_ip(&["link", "set", "lo", "up"])
        .and_then(|()| run_ip(&["link", "set", "host0", "up"]))
        .and_then(|()| {
            run_ip(&[
                "addr", "replace", &addr_cidr, "peer", &gw_cidr, "dev", "host0",
            ])
        })
        .and_then(|()| {
            run_ip(&[
                "route", "replace", "default", "via", gateway, "dev", "host0",
            ])
        })
    {
        let _ = writeln!(io::stderr(), "{msg}");
        return 1;
    }

    0
}

fn signal_child_and_reap(pid: libc::pid_t, go_w: i32, byte: u8) {
    // SAFETY: Signaling error byte to child and reaping it.
    unsafe {
        let _ = libc::write(go_w, (&raw const byte).cast(), 1);
        let mut status = 0;
        let _ = libc::waitpid(pid, &raw mut status, 0);
    }
}

fn configure_host_veth(host_if: &str, address: &str, gateway: &str) -> Result<(), (i32, String)> {
    let gw_cidr = format!("{gateway}/32");
    let addr_cidr = format!("{address}/32");
    run_ip(&["link", "set", host_if, "up"])?;
    run_ip(&[
        "addr", "replace", &gw_cidr, "peer", &addr_cidr, "dev", host_if,
    ])?;
    Ok(())
}

fn bind_mount_netns(src: &str, dst: &Path) -> io::Result<()> {
    let c_src = CString::new(src)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in source path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in target path"))?;
    // SAFETY: Bind-mounting `/proc/<pid>/ns/net` onto the empty target file.
    if unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_dst.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn cleanup_netns_mount(ns_path: &Path) {
    if let Ok(c_dst) = CString::new(ns_path.as_os_str().as_bytes()) {
        // SAFETY: Lazy-unmounting the netns file if currently mounted.
        unsafe {
            let _ = libc::umount2(c_dst.as_ptr(), libc::MNT_DETACH);
        }
    }
    let _ = fs::remove_file(ns_path);
}

fn apply_nft_script(lines: &[String]) -> Result<(), (i32, String)> {
    let body = format_nft_script(lines);
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| (1, format!("spawn nft: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(body.as_bytes())
            .map_err(|e| (1, format!("write nft stdin: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| (1, format!("wait nft: {e}")))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err((1, format!("nft -f - failed: {}", stderr.trim())))
    }
}

fn flush_conntrack(address: &str) -> Result<(), (i32, String)> {
    for flag in ["-s", "-d"] {
        let output = Command::new("conntrack")
            .args(["-D", flag, address])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| (1, format!("spawn conntrack: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !is_conntrack_empty_error(&stderr) {
                return Err((
                    1,
                    format!("conntrack -D {flag} {address} failed: {}", stderr.trim()),
                ));
            }
        }
    }
    Ok(())
}

fn run_ip(args: &[&str]) -> Result<(), (i32, String)> {
    let output = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| (1, format!("spawn ip {}: {e}", args.join(" "))))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err((
            1,
            format!("ip {} failed: {}", args.join(" "), stderr.trim()),
        ))
    }
}
