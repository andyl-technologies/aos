//! Unprivileged Nix 2.24.12 worker-protocol proxy (`aos-sbx-nixproxy`).
//!
//! Runs as an unprivileged non-trusted user (`nobody`) outside the sandbox and
//! mediates `/nix/var/nix/daemon-socket/socket` on behalf of a single sandbox:
//!
//! - Every worker operation is classified against [`aos_sandbox_core::nix_proxy::classify`].
//!   Administrative and unknown operations are refused fail-closed with a
//!   structured `STDERR_ERROR` frame without contacting the host Nix daemon.
//! - `SetOptions` (op 19) strips all client setting overrides via
//!   [`aos_sandbox_core::nix_proxy::sanitize`].
//! - Realization operations (`OpClass::Realize`) extract realized store paths and
//!   notify `aos-sandboxd` over the inherited per-sandbox callback socket (`FD 4`)
//!   so GC roots and closure-mode bind mounts are synchronized **before** the
//!   final `STDERR_LAST` reply reaches the sandbox client.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use aos_sandbox_core::nix_proxy::{OpClass, classify, sanitize};
use aos_sandbox_core::spec::valid_store_path;
use serde_json::{Value, json};

/// Host Nix daemon socket path.
pub const DEFAULT_UPSTREAM_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";

/// Client handshake magic (`"cxin"` little-endian).
pub const WORKER_MAGIC_1: u64 = 0x6e69_7863;
/// Server handshake magic (`"oixd"` little-endian).
pub const WORKER_MAGIC_2: u64 = 0x6478_696f;
/// Highest Nix worker protocol version supported by this proxy (Nix 2.24.12 = 1.37).
pub const MAX_PROTOCOL_VERSION: u64 = 0x0125;

/// Stderr frame tags in Nix worker protocol.
pub const STDERR_NEXT: u64 = 0x6f6c_6d67;
/// Server requests raw stream chunk from client.
pub const STDERR_READ: u64 = 0x6461_7461;
/// Server streams raw data chunk to client (e.g. `NarFromPath`).
pub const STDERR_WRITE: u64 = 0x6461_7416;
/// End of stderr stream; normal reply follows.
pub const STDERR_LAST: u64 = 0x616c_7473;
/// Operation failed with error payload.
pub const STDERR_ERROR: u64 = 0x6378_7470;
/// Structured logger activity start.
pub const STDERR_START_ACTIVITY: u64 = 0x5354_5254;
/// Structured logger activity stop.
pub const STDERR_STOP_ACTIVITY: u64 = 0x5354_4f50;
/// Structured logger activity result.
pub const STDERR_RESULT: u64 = 0x5253_4c54;

const MAX_STRING_BYTES: usize = 64 * 1024 * 1024;
const SD_LISTEN_FDS_START: i32 = 3;

/// Callback invoked after a realization succeeds and before replying to the client.
pub type SyncCallback = Arc<dyn Fn(&[String]) -> Result<(), String> + Send + Sync>;

/// Parsed CLI configuration for `aos-sbx-nixproxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixProxyConfig {
    /// Target sandbox ID.
    pub id: u64,
    /// Store visibility mode (`closure` or `open`).
    pub mode: String,
    /// Socket path to listen on if no inherited listener FD is present.
    pub listen: PathBuf,
    /// Upstream host `nix-daemon` socket path.
    pub upstream: PathBuf,
    /// Optional reconnectable daemon sync Unix socket path used if FD 4 is absent or disconnected.
    pub sync_socket: Option<PathBuf>,
}

/// Runs the `aos-sbx-nixproxy` daemon loop.
///
/// # Errors
/// Returns `(exit_code, message)` on invalid arguments or socket bind failure.
pub fn run_nix_proxy(args: &[String]) -> Result<(), (i32, String)> {
    let cfg = parse_proxy_args(args)?;

    let listen_fds = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0);

    let listener = if listen_fds >= 1 {
        // SAFETY: Systemd passed FD 3 (`SD_LISTEN_FDS_START`) as our bound listening socket.
        unsafe { UnixListener::from_raw_fd(SD_LISTEN_FDS_START) }
    } else {
        if let Some(parent) = cfg.listen.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&cfg.listen);
        UnixListener::bind(&cfg.listen)
            .map_err(|e| (1, format!("bind {}: {e}", cfg.listen.display())))?
    };

    let sync_cb: Option<SyncCallback> = if listen_fds >= 2 || cfg.sync_socket.is_some() {
        let initial_stream = if listen_fds >= 2 {
            // SAFETY: Systemd passed FD 4 as our per-sandbox daemon sync socketpair.
            Some(unsafe { UnixStream::from_raw_fd(SD_LISTEN_FDS_START + 1) })
        } else {
            None
        };
        let shared = Arc::new(Mutex::new(initial_stream));
        let fallback_sock = cfg.sync_socket.clone();
        Some(Arc::new(move |paths: &[String]| {
            send_sync_request(&shared, fallback_sock.as_deref(), paths)
        }))
    } else {
        None
    };

    serve_listener(listener, cfg.upstream, sync_cb);
    Ok(())
}

/// Accepts Nix client connections on `listener` and proxies each to `upstream`.
pub fn serve_listener(listener: UnixListener, upstream: PathBuf, sync_cb: Option<SyncCallback>) {
    for incoming in listener.incoming() {
        let Ok(client) = incoming else {
            continue;
        };
        let up = upstream.clone();
        let cb = sync_cb.clone();
        thread::spawn(move || {
            let _ = handle_client_session(client, &up, cb.as_ref());
        });
    }
}

/// Proxies one Nix worker-protocol client session to `upstream`.
///
/// # Errors
/// Returns an I/O error if connecting to `upstream` or reading/writing frames fails.
pub fn handle_client_session(
    mut client: UnixStream,
    upstream: &PathBuf,
    sync_cb: Option<&SyncCallback>,
) -> io::Result<()> {
    let mut server = UnixStream::connect(upstream)?;
    let minor = perform_handshake(&mut client, &mut server)?;

    loop {
        let op = match read_u64(&mut client) {
            Ok(v) => v,
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        };

        match classify(op) {
            OpClass::Refuse => {
                write_refusal_error(
                    &mut client,
                    minor,
                    &format!("operation {op} is not permitted by aos-sbx-nixproxy"),
                )?;
                client.flush()?;
                return Ok(());
            }
            OpClass::Settings => {
                handle_set_options(&mut client, &mut server, minor)?;
            }
            OpClass::Query => {
                handle_query_op(op, &mut client, &mut server, minor)?;
            }
            OpClass::Realize => {
                handle_realize_op(op, &mut client, &mut server, minor, sync_cb)?;
            }
        }
    }
}

fn parse_proxy_args(args: &[String]) -> Result<NixProxyConfig, (i32, String)> {
    let mut id: Option<u64> = None;
    let mut mode: Option<String> = None;
    let mut listen: Option<PathBuf> = None;
    let mut upstream = PathBuf::from(DEFAULT_UPSTREAM_SOCKET);
    let mut sync_socket: Option<PathBuf> = None;

    for arg in args {
        if let Some(v) = arg.strip_prefix("--id=") {
            id = Some(
                v.parse::<u64>()
                    .map_err(|_| (2, format!("invalid --id `{v}`")))?,
            );
        } else if let Some(v) = arg.strip_prefix("--mode=") {
            mode = Some(v.to_string());
        } else if let Some(v) = arg.strip_prefix("--listen=") {
            listen = Some(PathBuf::from(v));
        } else if let Some(v) = arg.strip_prefix("--upstream=") {
            upstream = PathBuf::from(v);
        } else if let Some(v) = arg.strip_prefix("--sync-socket=") {
            sync_socket = Some(PathBuf::from(v));
        } else {
            return Err((2, format!("unknown argument `{arg}`")));
        }
    }

    Ok(NixProxyConfig {
        id: id.ok_or_else(|| (2, "missing --id".to_string()))?,
        mode: mode.ok_or_else(|| (2, "missing --mode".to_string()))?,
        listen: listen.ok_or_else(|| (2, "missing --listen".to_string()))?,
        upstream,
        sync_socket,
    })
}

fn send_sync_on_stream(stream: &mut UnixStream, paths: &[String]) -> Result<(), String> {
    let line = format!("{}\n", json!({ "paths": paths }));
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("write sync request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush sync request: {e}"))?;

    let mut reader = BufReader::new(&*stream);
    let mut reply = String::new();
    reader
        .read_line(&mut reply)
        .map_err(|e| format!("read sync reply: {e}"))?;
    let trimmed = reply.trim();
    if trimmed == "ok" {
        Ok(())
    } else if let Some(err) = trimmed.strip_prefix("err:") {
        Err(err.trim().to_string())
    } else {
        Err(format!("unexpected daemon sync reply `{trimmed}`"))
    }
}

fn send_sync_request(
    shared: &Arc<Mutex<Option<UnixStream>>>,
    fallback_socket: Option<&std::path::Path>,
    paths: &[String],
) -> Result<(), String> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut guard = shared
        .lock()
        .map_err(|_| "sync channel lock poisoned".to_string())?;

    if let Some(stream) = guard.as_mut() {
        match send_sync_on_stream(stream, paths) {
            Ok(()) => return Ok(()),
            Err(_) if fallback_socket.is_some() => {
                // Inherited FD 4 disconnected (e.g. across daemon restart); reconnect below.
                *guard = None;
            }
            Err(err) => return Err(err),
        }
    }

    let Some(sock_path) = fallback_socket else {
        return Err("daemon sync channel unavailable".to_string());
    };
    let mut reconnected = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect sync socket {}: {e}", sock_path.display()))?;
    let res = send_sync_on_stream(&mut reconnected, paths);
    if res.is_ok() {
        *guard = Some(reconnected);
    }
    res
}

fn perform_handshake<C: Read + Write, S: Read + Write>(
    client: &mut C,
    server: &mut S,
) -> io::Result<u64> {
    let magic1 = read_u64(client)?;
    if magic1 != WORKER_MAGIC_1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad client magic {magic1:#x}"),
        ));
    }
    write_u64(server, WORKER_MAGIC_1)?;
    server.flush()?;

    let magic2 = read_u64(server)?;
    if magic2 != WORKER_MAGIC_2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad server magic {magic2:#x}"),
        ));
    }
    let server_ver = read_u64(server)?;
    let advertised_server_ver = server_ver.min(MAX_PROTOCOL_VERSION);
    write_u64(client, WORKER_MAGIC_2)?;
    write_u64(client, advertised_server_ver)?;
    client.flush()?;

    let client_ver = read_u64(client)?;
    let forwarded_client_ver = client_ver.min(MAX_PROTOCOL_VERSION);
    write_u64(server, forwarded_client_ver)?;

    let negotiated = advertised_server_ver.min(forwarded_client_ver);
    let minor = negotiated & 0xff;

    if minor >= 14 {
        let have_affinity = read_u64(client)?;
        write_u64(server, have_affinity)?;
        if have_affinity != 0 {
            let affinity = read_u64(client)?;
            write_u64(server, affinity)?;
        }
    }
    if minor >= 11 {
        let reserve_space = read_u64(client)?;
        write_u64(server, reserve_space)?;
    }
    server.flush()?;

    if minor >= 33 {
        let daemon_ver = read_bytes(server)?;
        write_bytes(client, &daemon_ver)?;
    }
    if minor >= 35 {
        let trusted = read_u64(server)?;
        write_u64(client, trusted)?;
    }

    let _ = relay_stderr(server, client, minor, false)?;
    client.flush()?;
    Ok(minor)
}

fn handle_set_options<C: Read + Write, S: Read + Write>(
    client: &mut C,
    server: &mut S,
    minor: u64,
) -> io::Result<()> {
    let mut header = [0u64; 12];
    for slot in &mut header {
        *slot = read_u64(client)?;
    }

    let mut overrides = Vec::new();
    if minor >= 12 {
        let count = read_u64(client)?;
        let count_usize = usize::try_from(count)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "overrides count overflow"))?;
        if count_usize > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many SetOptions overrides",
            ));
        }
        for _ in 0..count_usize {
            let key = read_string(client)?;
            let val = read_string(client)?;
            overrides.push((key, val));
        }
    }

    let sanitized = sanitize(overrides);
    write_u64(server, 19)?;
    for val in header {
        write_u64(server, val)?;
    }
    if minor >= 12 {
        write_u64(server, sanitized.len() as u64)?;
        for (k, v) in sanitized {
            write_string(server, &k)?;
            write_string(server, &v)?;
        }
    }
    server.flush()?;

    let _ = relay_stderr(server, client, minor, false)?;
    client.flush()?;
    Ok(())
}

fn handle_query_op<C: Read + Write, S: Read + Write>(
    op: u64,
    client: &mut C,
    server: &mut S,
    minor: u64,
) -> io::Result<()> {
    write_u64(server, op)?;

    // Forward op request arguments from client -> server.
    match op {
        1 | 3 | 5 | 6 | 11 | 18 | 21 | 22 | 26 | 29 | 33 | 38 | 41 | 43 => {
            relay_bytes(client, server)?;
        }
        13 | 23 => {}
        30 => {
            if minor >= 22 {
                relay_string_pairs(client, server)?;
            } else {
                relay_string_list(client, server)?;
            }
        }
        31 => {
            relay_string_list(client, server)?;
            if minor >= 27 {
                relay_u64(client, server)?;
            }
        }
        32 | 40 => {
            relay_string_list(client, server)?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported query op {other}"),
            ));
        }
    }
    server.flush()?;

    let ok = relay_stderr(server, client, minor, false)?;
    if !ok {
        client.flush()?;
        return Ok(());
    }

    // Forward op reply payload from server -> client.
    match op {
        1 | 3 | 11 | 13 => {
            relay_u64(server, client)?;
        }
        5 | 6 | 22 | 23 | 31 | 32 | 33 => {
            relay_string_list(server, client)?;
        }
        18 | 29 => {
            relay_bytes(server, client)?;
        }
        21 => {
            let found = relay_u64(server, client)?;
            if found != 0 {
                relay_bytes(server, client)?; // deriver
                relay_string_list(server, client)?; // refs
                relay_u64(server, client)?; // downloadSize
                relay_u64(server, client)?; // narSize
            }
        }
        26 => {
            let valid = relay_u64(server, client)?;
            if valid != 0 {
                relay_valid_path_info_body(server, client, minor)?;
            }
        }
        30 => {
            let count = relay_u64(server, client)?;
            for _ in 0..count {
                relay_bytes(server, client)?; // path
                relay_bytes(server, client)?; // deriver
                relay_string_list(server, client)?; // refs
                relay_u64(server, client)?; // downloadSize
                relay_u64(server, client)?; // narSize
            }
        }
        38 => {}
        40 => {
            relay_string_list(server, client)?; // willBuild
            relay_string_list(server, client)?; // willSubstitute
            relay_string_list(server, client)?; // unknown
            relay_u64(server, client)?; // downloadSize
            relay_u64(server, client)?; // narSize
        }
        41 => {
            relay_string_pairs(server, client)?;
        }
        43 => {
            if minor >= 31 {
                relay_string_list(server, client)?;
            } else {
                relay_bytes(server, client)?;
            }
        }
        _ => {}
    }

    client.flush()?;
    Ok(())
}

fn handle_realize_op<C: Read + Write, S: Read + Write>(
    op: u64,
    client: &mut C,
    server: &mut S,
    minor: u64,
    sync_cb: Option<&SyncCallback>,
) -> io::Result<()> {
    write_u64(server, op)?;

    let mut known_paths: Vec<String> = Vec::new();
    match op {
        7 => {
            // AddToStore
            if minor >= 25 {
                relay_bytes(client, server)?; // name
                relay_bytes(client, server)?; // camStr
                relay_string_list(client, server)?; // refs
                relay_u64(client, server)?; // repair
                relay_framed_source(client, server)?;
            } else {
                relay_bytes(client, server)?; // baseName
                relay_u64(client, server)?; // fixed
                relay_u64(client, server)?; // recursive
                relay_bytes(client, server)?; // hashAlgo
                // Legacy AddToStore streams raw NAR inside STDERR_READ or inline.
            }
        }
        8 => {
            // AddTextToStore
            relay_bytes(client, server)?; // suffix
            relay_bytes(client, server)?; // contents
            relay_string_list(client, server)?; // refs
        }
        9 => {
            // BuildPaths
            let drvs = read_string_list(client)?;
            write_string_list(server, &drvs)?;
            for drv in drvs {
                if let Some(p) = extract_store_path_candidate(&drv) {
                    known_paths.push(p);
                }
            }
            if minor >= 15 {
                relay_u64(client, server)?; // buildMode
            }
        }
        10 => {
            // EnsurePath
            let path = read_string(client)?;
            write_string(server, &path)?;
            if valid_store_path(&path) {
                known_paths.push(path);
            }
        }
        36 => {
            // BuildDerivation
            let drv_path = read_string(client)?;
            write_string(server, &drv_path)?;
            if valid_store_path(&drv_path) {
                known_paths.push(drv_path);
            }
            // BasicDerivation: outputs, inputSrcs, platform, builder, args, env
            let out_count = relay_u64(client, server)?;
            for _ in 0..out_count {
                relay_bytes(client, server)?; // name
                let out_path = read_string(client)?;
                write_string(server, &out_path)?;
                if valid_store_path(&out_path) {
                    known_paths.push(out_path);
                }
                relay_bytes(client, server)?; // hashAlgo
                relay_bytes(client, server)?; // hash
            }
            relay_string_list(client, server)?; // inputSrcs
            relay_bytes(client, server)?; // platform
            relay_bytes(client, server)?; // builder
            relay_string_list(client, server)?; // args
            relay_string_pairs(client, server)?; // env
            relay_u64(client, server)?; // buildMode
        }
        39 => {
            // AddToStoreNar
            let path = read_string(client)?;
            write_string(server, &path)?;
            if valid_store_path(&path) {
                known_paths.push(path);
            }
            relay_bytes(client, server)?; // deriver
            relay_bytes(client, server)?; // narHash
            relay_string_list(client, server)?; // refs
            relay_u64(client, server)?; // regTime
            let nar_size = relay_u64(client, server)?;
            relay_u64(client, server)?; // ultimate
            relay_string_list(client, server)?; // sigs
            relay_bytes(client, server)?; // ca
            relay_u64(client, server)?; // repair
            relay_u64(client, server)?; // dontCheckSigs
            if minor >= 23 {
                relay_framed_source(client, server)?;
            } else {
                copy_exact(client, server, nar_size)?;
            }
        }
        44 => {
            // AddMultipleToStore
            relay_u64(client, server)?; // repair
            relay_u64(client, server)?; // dontCheckSigs
            let paths = relay_add_multiple_framed(client, server, minor)?;
            known_paths.extend(paths);
        }
        46 => {
            // BuildPathsWithResults
            let drvs = read_string_list(client)?;
            write_string_list(server, &drvs)?;
            for drv in drvs {
                if let Some(p) = extract_store_path_candidate(&drv) {
                    known_paths.push(p);
                }
            }
            relay_u64(client, server)?; // buildMode
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported realize op {other}"),
            ));
        }
    }
    server.flush()?;

    // Hold `STDERR_LAST` so we can register GC roots & mount closure before replying!
    let ok = relay_stderr(server, client, minor, true)?;
    if !ok {
        client.flush()?;
        return Ok(());
    }

    // Buffer the reply payload while extracting realized store paths.
    let mut reply_buf: Vec<u8> = Vec::new();
    match op {
        7 => {
            if minor >= 25 {
                let path = read_string(server)?;
                write_string(&mut reply_buf, &path)?;
                if valid_store_path(&path) {
                    known_paths.push(path);
                }
                relay_valid_path_info_body(server, &mut reply_buf, minor)?;
            } else {
                let path = read_string(server)?;
                write_string(&mut reply_buf, &path)?;
                if valid_store_path(&path) {
                    known_paths.push(path);
                }
            }
        }
        8 => {
            let path = read_string(server)?;
            write_string(&mut reply_buf, &path)?;
            if valid_store_path(&path) {
                known_paths.push(path);
            }
        }
        9 | 10 => {
            relay_u64(server, &mut reply_buf)?;
        }
        36 => {
            let extra = relay_build_result(server, &mut reply_buf, minor)?;
            known_paths.extend(extra);
        }
        39 | 44 => {}
        46 => {
            let count = relay_u64(server, &mut reply_buf)?;
            for _ in 0..count {
                let derived = read_string(server)?;
                write_string(&mut reply_buf, &derived)?;
                if let Some(p) = extract_store_path_candidate(&derived) {
                    known_paths.push(p);
                }
                let extra = relay_build_result(server, &mut reply_buf, minor)?;
                known_paths.extend(extra);
            }
        }
        _ => {}
    }

    known_paths.sort();
    known_paths.dedup();

    if let Some(cb) = sync_cb
        && !known_paths.is_empty()
        && let Err(err) = cb(&known_paths)
    {
        write_refusal_error(
            client,
            minor,
            &format!("aos-sbx-nixproxy store sync failed: {err}"),
        )?;
        client.flush()?;
        return Ok(());
    }

    write_u64(client, STDERR_LAST)?;
    client.write_all(&reply_buf)?;
    client.flush()?;
    Ok(())
}

fn relay_build_result<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    minor: u64,
) -> io::Result<Vec<String>> {
    let mut paths = Vec::new();
    let _status = relay_u64(src, dst)?;
    relay_bytes(src, dst)?; // errorMsg
    if minor >= 29 {
        relay_u64(src, dst)?; // timesBuilt
        relay_u64(src, dst)?; // isNonDeterministic
        relay_u64(src, dst)?; // startTime
        relay_u64(src, dst)?; // stopTime
    }
    if minor >= 37 {
        // Optional CPU user/system times (present from protocol 1.37 when flag != 0)
        for _ in 0..2 {
            let present = relay_u64(src, dst)?;
            if present != 0 {
                relay_u64(src, dst)?;
            }
        }
    }
    if minor >= 28 {
        let count = relay_u64(src, dst)?;
        for _ in 0..count {
            relay_bytes(src, dst)?; // DrvOutput id
            let json_str = read_string(src)?;
            write_string(dst, &json_str)?;
            if let Ok(val) = serde_json::from_str::<Value>(&json_str)
                && let Some(out_path) = val.get("outPath").and_then(Value::as_str)
                && valid_store_path(out_path)
            {
                paths.push(out_path.to_string());
            }
        }
    }
    Ok(paths)
}

fn relay_add_multiple_framed<R: Read, W: Write>(
    client: &mut R,
    server: &mut W,
    minor: u64,
) -> io::Result<Vec<String>> {
    let mut reader = FramedPassthroughReader::new(client, server);
    let mut paths = Vec::new();
    let count = read_u64(&mut reader)?;
    for _ in 0..count {
        let path = read_string(&mut reader)?;
        if valid_store_path(&path) {
            paths.push(path);
        }
        let _deriver = read_bytes(&mut reader)?;
        let _nar_hash = read_bytes(&mut reader)?;
        let _refs = read_string_list(&mut reader)?;
        let _reg_time = read_u64(&mut reader)?;
        let nar_size = read_u64(&mut reader)?;
        if minor >= 16 {
            let _ultimate = read_u64(&mut reader)?;
            let _sigs = read_string_list(&mut reader)?;
            let _ca = read_bytes(&mut reader)?;
        }
        skip_exact(&mut reader, nar_size)?;
    }
    reader.drain_to_eof()?;
    Ok(paths)
}

struct FramedPassthroughReader<'a, R: Read, W: Write> {
    src: &'a mut R,
    dst: &'a mut W,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<'a, R: Read, W: Write> FramedPassthroughReader<'a, R, W> {
    fn new(src: &'a mut R, dst: &'a mut W) -> Self {
        Self {
            src,
            dst,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    fn refill(&mut self) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        let len = read_u64(self.src)?;
        write_u64(self.dst, len)?;
        if len == 0 {
            self.eof = true;
            self.buf.clear();
            self.pos = 0;
            return Ok(());
        }
        let chunk_len = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "framed chunk too large"))?;
        if chunk_len > MAX_STRING_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "framed chunk exceeds limit",
            ));
        }
        self.buf.resize(chunk_len, 0);
        self.src.read_exact(&mut self.buf)?;
        self.dst.write_all(&self.buf)?;
        self.pos = 0;
        Ok(())
    }

    fn drain_to_eof(&mut self) -> io::Result<()> {
        while !self.eof {
            self.pos = self.buf.len();
            self.refill()?;
        }
        Ok(())
    }
}

impl<R: Read, W: Write> Read for FramedPassthroughReader<'_, R, W> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.refill()?;
        }
        let avail = self.buf.len() - self.pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn relay_valid_path_info_body<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    minor: u64,
) -> io::Result<()> {
    relay_bytes(src, dst)?; // deriver
    relay_bytes(src, dst)?; // narHash
    relay_string_list(src, dst)?; // references
    relay_u64(src, dst)?; // registrationTime
    relay_u64(src, dst)?; // narSize
    if minor >= 16 {
        relay_u64(src, dst)?; // ultimate
        relay_string_list(src, dst)?; // sigs
        relay_bytes(src, dst)?; // ca
    }
    Ok(())
}

fn relay_stderr<S: Read + Write, C: Read + Write>(
    server: &mut S,
    client: &mut C,
    minor: u64,
    hold_last: bool,
) -> io::Result<bool> {
    loop {
        let tag = read_u64(server)?;
        match tag {
            STDERR_NEXT => {
                write_u64(client, tag)?;
                relay_bytes(server, client)?;
                client.flush()?;
            }
            STDERR_READ => {
                write_u64(client, tag)?;
                relay_u64(server, client)?;
                client.flush()?;
                relay_bytes(client, server)?;
                server.flush()?;
            }
            STDERR_WRITE => {
                write_u64(client, tag)?;
                relay_bytes(server, client)?;
                client.flush()?;
            }
            STDERR_START_ACTIVITY => {
                write_u64(client, tag)?;
                relay_u64(server, client)?; // act
                relay_u64(server, client)?; // lvl
                relay_u64(server, client)?; // type
                relay_bytes(server, client)?; // text
                relay_fields(server, client)?; // fields
                relay_u64(server, client)?; // parent
                client.flush()?;
            }
            STDERR_STOP_ACTIVITY => {
                write_u64(client, tag)?;
                relay_u64(server, client)?; // act
                client.flush()?;
            }
            STDERR_RESULT => {
                write_u64(client, tag)?;
                relay_u64(server, client)?; // act
                relay_u64(server, client)?; // type
                relay_fields(server, client)?; // fields
                client.flush()?;
            }
            STDERR_LAST => {
                if !hold_last {
                    write_u64(client, tag)?;
                }
                return Ok(true);
            }
            STDERR_ERROR => {
                write_u64(client, tag)?;
                if minor >= 26 {
                    relay_bytes(server, client)?; // type ("Error")
                    relay_u64(server, client)?; // level
                    relay_bytes(server, client)?; // name ("Error")
                    relay_bytes(server, client)?; // msg
                    let have_pos = relay_u64(server, client)?;
                    if have_pos != 0 {
                        relay_u64(server, client)?;
                        relay_u64(server, client)?;
                        relay_u64(server, client)?;
                    }
                    let traces = relay_u64(server, client)?;
                    for _ in 0..traces {
                        let t_pos = relay_u64(server, client)?;
                        if t_pos != 0 {
                            relay_u64(server, client)?;
                            relay_u64(server, client)?;
                            relay_u64(server, client)?;
                        }
                        relay_bytes(server, client)?; // trace msg
                    }
                } else {
                    relay_bytes(server, client)?; // msg
                    relay_u64(server, client)?; // exitStatus
                }
                client.flush()?;
                return Ok(false);
            }
            unknown => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown Nix stderr tag {unknown:#x}"),
                ));
            }
        }
    }
}

/// Writes a structured Nix `STDERR_ERROR` refusal frame to `dst`.
///
/// # Errors
/// Returns an I/O error if writing fails.
pub fn write_refusal_error<W: Write>(dst: &mut W, minor: u64, message: &str) -> io::Result<()> {
    write_u64(dst, STDERR_ERROR)?;
    if minor >= 26 {
        write_string(dst, "Error")?; // type
        write_u64(dst, 0)?; // level = lvlError
        write_string(dst, "Error")?; // name
        write_string(dst, message)?; // msg
        write_u64(dst, 0)?; // havePos = false
        write_u64(dst, 0)?; // traces = []
    } else {
        write_string(dst, message)?;
        write_u64(dst, 1)?;
    }
    Ok(())
}

/// Extracts a valid `/nix/store/...` path candidate from a Nix worker-protocol
/// path token, stripping both legacy `!out` and Nix 2.24 `^out` output suffixes.
#[must_use]
pub fn extract_store_path_candidate(raw: &str) -> Option<String> {
    let base = raw.split(['!', '^']).next().unwrap_or(raw);
    if valid_store_path(base) {
        Some(base.to_string())
    } else {
        None
    }
}

fn relay_fields<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<()> {
    let count = relay_u64(src, dst)?;
    for _ in 0..count {
        let kind = relay_u64(src, dst)?;
        if kind == 0 {
            relay_u64(src, dst)?;
        } else {
            relay_bytes(src, dst)?;
        }
    }
    Ok(())
}

fn relay_framed_source<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    loop {
        let len = read_u64(src)?;
        write_u64(dst, len)?;
        if len == 0 {
            return Ok(());
        }
        let mut remaining = len;
        while remaining > 0 {
            let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            src.read_exact(&mut buf[..chunk])?;
            dst.write_all(&buf[..chunk])?;
            remaining -= chunk as u64;
        }
    }
}

fn copy_exact<R: Read, W: Write>(src: &mut R, dst: &mut W, mut remaining: u64) -> io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    while remaining > 0 {
        let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        src.read_exact(&mut buf[..chunk])?;
        dst.write_all(&buf[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(())
}

fn skip_exact<R: Read>(src: &mut R, mut remaining: u64) -> io::Result<()> {
    let mut buf = vec![0u8; 65_536];
    while remaining > 0 {
        let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        src.read_exact(&mut buf[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(())
}

fn relay_u64<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<u64> {
    let v = read_u64(src)?;
    write_u64(dst, v)?;
    Ok(v)
}

fn relay_bytes<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<()> {
    let data = read_bytes(src)?;
    write_bytes(dst, &data)
}

fn relay_string_list<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<()> {
    let count = relay_u64(src, dst)?;
    for _ in 0..count {
        relay_bytes(src, dst)?;
    }
    Ok(())
}

fn relay_string_pairs<R: Read, W: Write>(src: &mut R, dst: &mut W) -> io::Result<()> {
    let count = relay_u64(src, dst)?;
    for _ in 0..count {
        relay_bytes(src, dst)?;
        relay_bytes(src, dst)?;
    }
    Ok(())
}

/// Reads a little-endian `u64` from Nix worker protocol stream `src`.
///
/// # Errors
/// Returns an I/O error on EOF or read failure.
pub fn read_u64<R: Read>(src: &mut R) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    src.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Writes a little-endian `u64` to Nix worker protocol stream `dst`.
///
/// # Errors
/// Returns an I/O error on write failure.
pub fn write_u64<W: Write>(dst: &mut W, val: u64) -> io::Result<()> {
    dst.write_all(&val.to_le_bytes())
}

/// Reads an 8-byte-padded Nix byte string from `src`.
///
/// # Errors
/// Returns an I/O error on EOF, oversized payload, or read failure.
pub fn read_bytes<R: Read>(src: &mut R) -> io::Result<Vec<u8>> {
    let len = read_u64(src)?;
    let len_usize = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "string length overflow"))?;
    if len_usize > MAX_STRING_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Nix wire string length {len_usize} exceeds limit"),
        ));
    }
    let mut data = vec![0u8; len_usize];
    src.read_exact(&mut data)?;
    let pad = (8 - (len_usize % 8)) % 8;
    if pad > 0 {
        let mut pad_buf = [0u8; 8];
        src.read_exact(&mut pad_buf[..pad])?;
    }
    Ok(data)
}

/// Writes an 8-byte-padded Nix byte string to `dst`.
///
/// # Errors
/// Returns an I/O error on write failure.
pub fn write_bytes<W: Write>(dst: &mut W, data: &[u8]) -> io::Result<()> {
    write_u64(dst, data.len() as u64)?;
    dst.write_all(data)?;
    let pad = (8 - (data.len() % 8)) % 8;
    if pad > 0 {
        let zeros = [0u8; 8];
        dst.write_all(&zeros[..pad])?;
    }
    Ok(())
}

/// Reads a UTF-8 Nix string from `src`.
///
/// # Errors
/// Returns an I/O error on read failure or invalid UTF-8.
pub fn read_string<R: Read>(src: &mut R) -> io::Result<String> {
    let data = read_bytes(src)?;
    String::from_utf8(data)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {e}")))
}

/// Writes a UTF-8 Nix string to `dst`.
///
/// # Errors
/// Returns an I/O error on write failure.
pub fn write_string<W: Write>(dst: &mut W, text: &str) -> io::Result<()> {
    write_bytes(dst, text.as_bytes())
}

/// Reads a Nix string list/set from `src`.
///
/// # Errors
/// Returns an I/O error on read failure.
pub fn read_string_list<R: Read>(src: &mut R) -> io::Result<Vec<String>> {
    let count = read_u64(src)?;
    let count_usize = usize::try_from(count)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "list count overflow"))?;
    let mut out = Vec::with_capacity(count_usize.min(1024));
    for _ in 0..count_usize {
        out.push(read_string(src)?);
    }
    Ok(out)
}

/// Writes a Nix string list/set to `dst`.
///
/// # Errors
/// Returns an I/O error on write failure.
pub fn write_string_list<W: Write>(dst: &mut W, items: &[String]) -> io::Result<()> {
    write_u64(dst, items.len() as u64)?;
    for item in items {
        write_string(dst, item)?;
    }
    Ok(())
}
