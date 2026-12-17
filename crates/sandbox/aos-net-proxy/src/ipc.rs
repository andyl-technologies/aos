//! Host-only `SCM_RIGHTS` Unix domain socket IPC (`/run/aos-net-proxy/fetch.sock`)
//! and [`UnixFetchProxyClient`] (`impl FetchProxyClient`).
//!
//! Protocol (length-prefixed JSON + optional `SCM_RIGHTS` read-only FD):
//! - Request frame: `4-byte BE length` + UTF-8 JSON object containing
//!   `version`, `sandboxId`, mandatory non-empty `disclosureDomain`, `network`,
//!   `allowFetchNetwork`, `urls`, `hashAlg`, `expectedDigest`, `mode`.
//! - Response frame: `4-byte BE length` + UTF-8 JSON object sent via `sendmsg`
//!   with one read-only `O_RDONLY | O_CLOEXEC` file descriptor in `SCM_RIGHTS`
//!   on `"result": "ok"`, or zero FDs on `"result": "error"`.
//! - The receiver calls `recvmsg` with `MSG_CMSG_CLOEXEC`, checks `MSG_CTRUNC`,
//!   wraps every received FD in `OwnedFd` (rejecting `>1` FD with zero leaks),
//!   and verifies the FD via `fstat` (`S_IFREG` + exact `st_size == size`).

use std::fs;
use std::io::{self, IoSlice, IoSliceMut, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aos_sandbox_core::spec::Network;
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, watch};

use super::fetch::{DEFAULT_MAX_TRANSFER_DURATION, FetchProxy};
use super::policy::{FetchRequestContext, validate_domain};
use super::store::{DiskFetchBlobStore, create_exclusive_staging_file, ensure_private_staging_dir};
use super::traits::{
    BoxFuture, FetchBlobRef, FetchFdReply, FetchHashAlg, FetchMode, FetchProxyClient,
    PeerAuthenticator, PeerIdentity, ProxyError,
};

/// Maximum JSON request/response frame size on `fetch.sock` (`256 KiB`).
pub const MAX_FETCH_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Default server-side `SO_RCVTIMEO` / `SO_SNDTIMEO` on `fetch.sock` (`30 s`).
pub const DEFAULT_FETCH_IPC_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum concurrent client connections accepted on `fetch.sock`.
pub const MAX_CONCURRENT_FETCH_IPC_CONNECTIONS: usize = 64;

/// Number of `RawFd` slots allocated in the `recvmsg` control buffer so excess
/// descriptors sent by a misbehaving peer are received, wrapped, and closed cleanly.
const MAX_CMSG_FDS: usize = 8;

/// Serves the host-only `fetch.sock` listener until `shutdown_rx` becomes `true`.
///
/// # Errors
/// Returns [`ProxyError::Ipc`] if accepting connections fails fatally.
pub async fn serve_fetch_socket(
    listener: UnixListener,
    proxy: Arc<FetchProxy>,
    peer_auth: Arc<dyn PeerAuthenticator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_FETCH_IPC_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            acquired = conn_sem.clone().acquire_owned() => match acquired {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        tokio::select! {
            changed = shutdown_rx.changed() => {
                drop(permit);
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|err| ProxyError::Ipc {
                    message: format!("accept fetch socket: {err}"),
                })?;
                let proxy = Arc::clone(&proxy);
                let auth = Arc::clone(&peer_auth);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_fetch_conn(stream, proxy, auth).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_fetch_conn(
    stream: tokio::net::UnixStream,
    proxy: Arc<FetchProxy>,
    peer_auth: Arc<dyn PeerAuthenticator>,
) -> Result<(), ProxyError> {
    let std_stream = stream.into_std().map_err(|err| ProxyError::Ipc {
        message: format!("convert UnixStream: {err}"),
    })?;
    let _ = std_stream.set_nonblocking(false);
    let _ = std_stream.set_read_timeout(Some(DEFAULT_FETCH_IPC_IO_TIMEOUT));
    let _ = std_stream.set_write_timeout(Some(DEFAULT_FETCH_IPC_IO_TIMEOUT));

    // Only authorized host broker/daemon processes may call fetch.sock — never sandboxes.
    match peer_auth.authenticate_unix(std_stream.as_fd()) {
        Ok(PeerIdentity::HostBroker { .. }) => {}
        Ok(PeerIdentity::Sandbox(id)) => {
            let err_json = json!({
                "version": 1,
                "result": "error",
                "message": format!("sandbox {id} is not permitted on host fetch.sock"),
            });
            let _ = send_frame_with_optional_fd(&std_stream, &err_json, None);
            return Ok(());
        }
        Err(err) => {
            let err_json = json!({
                "version": 1,
                "result": "error",
                "message": err.to_string(),
            });
            let _ = send_frame_with_optional_fd(&std_stream, &err_json, None);
            return Ok(());
        }
    }

    let req = tokio::task::spawn_blocking({
        let s = std_stream.try_clone().map_err(|err| ProxyError::Ipc {
            message: format!("clone fetch stream: {err}"),
        })?;
        move || recv_frame_with_optional_fd(&s)
    })
    .await
    .map_err(|err| ProxyError::Ipc {
        message: format!("join fetch read task: {err}"),
    })??
    .0;

    let outcome = dispatch_fetch_request(&proxy, &req).await;

    tokio::task::spawn_blocking(move || match outcome {
        Ok(reply) => {
            let payload = json!({
                "version": 1,
                "result": "ok",
                "domain": reply.domain,
                "size": reply.size,
                "sha256": hex::encode(reply.sha256),
                "sha512": hex::encode(reply.sha512),
                "blake3": hex::encode(reply.blake3),
            });
            send_frame_with_optional_fd(&std_stream, &payload, Some(reply.fd.as_raw_fd()))
        }
        Err(err) => {
            let payload = json!({
                "version": 1,
                "result": "error",
                "message": err.to_string(),
            });
            send_frame_with_optional_fd(&std_stream, &payload, None)
        }
    })
    .await
    .map_err(|err| ProxyError::Ipc {
        message: format!("join fetch write task: {err}"),
    })?
}

async fn dispatch_fetch_request(
    proxy: &FetchProxy,
    req: &Value,
) -> Result<FetchFdReply, ProxyError> {
    let sandbox_id = req.get("sandboxId").and_then(Value::as_u64);
    let disclosure_domain = req
        .get("disclosureDomain")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProxyError::Ipc {
            message: "missing non-empty `disclosureDomain`".to_string(),
        })?
        .to_string();
    validate_domain(&disclosure_domain)?;

    let net_val = req.get("network").ok_or_else(|| ProxyError::Ipc {
        message: "missing `network`".to_string(),
    })?;
    let network = Network::from_json(net_val).map_err(|err| ProxyError::Ipc {
        message: format!("invalid `network`: {err}"),
    })?;
    let allow_fetch_network = req
        .get("allowFetchNetwork")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let urls: Vec<String> = req
        .get("urls")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mode: FetchMode = req
        .get("mode")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|err| ProxyError::Ipc {
            message: format!("invalid `mode`: {err}"),
        })?
        .unwrap_or(FetchMode::VerifiedFlat);

    let ctx = FetchRequestContext {
        sandbox_id,
        disclosure_domain,
        network,
        allow_fetch_network,
    };

    match mode {
        FetchMode::VerifiedFlat => {
            let alg_str =
                req.get("hashAlg")
                    .and_then(Value::as_str)
                    .ok_or_else(|| ProxyError::Ipc {
                        message: "missing `hashAlg`".to_string(),
                    })?;
            let hash_alg = FetchHashAlg::parse(alg_str).ok_or_else(|| ProxyError::Ipc {
                message: format!("unsupported `hashAlg` `{alg_str}`"),
            })?;
            let expected = req
                .get("expectedDigest")
                .and_then(Value::as_str)
                .ok_or_else(|| ProxyError::Ipc {
                    message: "missing `expectedDigest`".to_string(),
                })?;

            let (blob, locked_fd) = proxy
                .fetch_verified_fd(&ctx, &urls, hash_alg, expected)
                .await?;
            let fd = match locked_fd {
                Some(fd) => fd,
                None => {
                    open_blob_ref_readonly_fd(&blob, proxy.config().raw_staging_dir.as_deref())?
                }
            };
            Ok(FetchFdReply {
                domain: blob.domain,
                size: blob.size,
                sha256: blob.sha256,
                sha512: blob.sha512,
                blake3: blob.blake3,
                fd,
            })
        }
        FetchMode::UnverifiedRawForUnpack => proxy.fetch_unverified_raw_fd(&ctx, &urls).await,
    }
}

fn open_blob_ref_readonly_fd(
    blob: &FetchBlobRef,
    staging_dir: Option<&Path>,
) -> Result<OwnedFd, ProxyError> {
    if let Some(path) = &blob.path {
        return DiskFetchBlobStore::open_readonly_fd(path);
    }
    if let Some(bytes) = &blob.inline_bytes {
        // Materialize in-memory test blobs into an unlinked read-only FD inside
        // a private `0o700` staging directory using `O_CREAT | O_EXCL | O_NOFOLLOW`.
        let dir = ensure_private_staging_dir(staging_dir)?;
        let (tmp, mut f) = create_exclusive_staging_file(&dir, "memfd-fallback")?;
        if let Err(err) = f.write_all(bytes).and_then(|()| f.flush()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(ProxyError::Storage {
                message: format!("write staging: {err}"),
            });
        }
        drop(f);
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400));
        let ro = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .map_err(|err| {
                let _ = fs::remove_file(&tmp);
                ProxyError::Storage {
                    message: format!("reopen staging: {err}"),
                }
            })?;
        let _ = fs::remove_file(&tmp);
        return Ok(OwnedFd::from(ro));
    }
    Err(ProxyError::Storage {
        message: "FetchBlobRef contains neither on-disk path nor inline bytes".to_string(),
    })
}

/// Production [`FetchProxyClient`] communicating with `aos-net-proxy` over
/// `/run/aos-net-proxy/fetch.sock` using `SCM_RIGHTS` FD handoff.
#[derive(Debug, Clone)]
pub struct UnixFetchProxyClient {
    socket_path: PathBuf,
}

impl UnixFetchProxyClient {
    /// Creates a client bound to `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Returns the configured Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl FetchProxyClient for UnixFetchProxyClient {
    fn fetch_fd<'a>(
        &'a self,
        ctx: &'a FetchRequestContext,
        urls: &'a [String],
        hash_alg: FetchHashAlg,
        expected_digest: &'a str,
        mode: FetchMode,
    ) -> BoxFuture<'a, Result<FetchFdReply, ProxyError>> {
        let socket_path = self.socket_path.clone();
        let req = json!({
            "version": 1,
            "sandboxId": ctx.sandbox_id,
            "disclosureDomain": ctx.disclosure_domain,
            "network": ctx.network.to_json(),
            "allowFetchNetwork": ctx.allow_fetch_network,
            "urls": urls,
            "hashAlg": hash_alg.as_str(),
            "expectedDigest": expected_digest,
            "mode": mode,
        });

        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let stream =
                    StdUnixStream::connect(&socket_path).map_err(|err| ProxyError::Ipc {
                        message: format!("connect {}: {err}", socket_path.display()),
                    })?;
                let _ = stream.set_write_timeout(Some(DEFAULT_FETCH_IPC_IO_TIMEOUT));
                let _ = stream.set_read_timeout(Some(
                    DEFAULT_MAX_TRANSFER_DURATION + DEFAULT_FETCH_IPC_IO_TIMEOUT,
                ));
                send_frame_with_optional_fd(&stream, &req, None)?;
                let (reply, fd_opt) = recv_frame_with_optional_fd(&stream)?;

                if reply.get("result").and_then(Value::as_str) != Some("ok") {
                    let msg = reply
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown fetch proxy error");
                    return Err(ProxyError::PolicyDenied {
                        reason: msg.to_string(),
                    });
                }

                let fd = fd_opt.ok_or_else(|| ProxyError::Ipc {
                    message: "fetch proxy reply missing SCM_RIGHTS file descriptor".to_string(),
                })?;
                let size =
                    reply
                        .get("size")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| ProxyError::Ipc {
                            message: "fetch proxy reply missing `size`".to_string(),
                        })?;
                let domain = reply
                    .get("domain")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| ProxyError::Ipc {
                        message: "fetch proxy reply missing non-empty `domain`".to_string(),
                    })?
                    .to_string();
                validate_domain(&domain)?;
                let sha256 = parse_hex_32(reply.get("sha256").and_then(Value::as_str))?;
                let sha512 = parse_hex_64(reply.get("sha512").and_then(Value::as_str))?;
                let blake3 = parse_hex_32(reply.get("blake3").and_then(Value::as_str))?;

                verify_regular_fd_size(fd.as_raw_fd(), size)?;

                Ok(FetchFdReply {
                    domain,
                    size,
                    sha256,
                    sha512,
                    blake3,
                    fd,
                })
            })
            .await
            .map_err(|err| ProxyError::Ipc {
                message: format!("join fetch client task: {err}"),
            })?
        })
    }
}

fn parse_hex_32(raw: Option<&str>) -> Result<[u8; 32], ProxyError> {
    let s = raw.ok_or_else(|| ProxyError::Ipc {
        message: "missing 32-byte hex digest in fetch reply".to_string(),
    })?;
    let bytes = hex::decode(s).map_err(|err| ProxyError::Ipc {
        message: format!("invalid hex digest: {err}"),
    })?;
    <[u8; 32]>::try_from(bytes).map_err(|_| ProxyError::Ipc {
        message: "digest length mismatch (expected 32 bytes)".to_string(),
    })
}

fn parse_hex_64(raw: Option<&str>) -> Result<[u8; 64], ProxyError> {
    let s = raw.ok_or_else(|| ProxyError::Ipc {
        message: "missing 64-byte hex digest in fetch reply".to_string(),
    })?;
    let bytes = hex::decode(s).map_err(|err| ProxyError::Ipc {
        message: format!("invalid hex digest: {err}"),
    })?;
    <[u8; 64]>::try_from(bytes).map_err(|_| ProxyError::Ipc {
        message: "digest length mismatch (expected 64 bytes)".to_string(),
    })
}

fn verify_regular_fd_size(fd: RawFd, expected_size: u64) -> Result<(), ProxyError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` is a valid open descriptor and `stat` is a valid out-pointer.
    let rc = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(ProxyError::Ipc {
            message: format!("fstat received FD: {}", io::Error::last_os_error()),
        });
    }
    // SAFETY: `fstat` succeeded and initialized `stat`.
    let st = unsafe { stat.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(ProxyError::Ipc {
            message: "received SCM_RIGHTS FD is not a regular file".to_string(),
        });
    }
    let actual_size = u64::try_from(st.st_size).map_err(|_| ProxyError::Ipc {
        message: "negative st_size on received FD".to_string(),
    })?;
    if actual_size != expected_size {
        return Err(ProxyError::Ipc {
            message: format!(
                "received FD size mismatch: fstat={actual_size}, declared={expected_size}"
            ),
        });
    }
    Ok(())
}

pub(crate) fn send_frame_with_optional_fd(
    stream: &StdUnixStream,
    val: &Value,
    fd: Option<RawFd>,
) -> Result<(), ProxyError> {
    let body = serde_json::to_vec(val).map_err(|err| ProxyError::Ipc {
        message: format!("encode fetch frame: {err}"),
    })?;
    if body.len() > MAX_FETCH_IPC_FRAME_BYTES {
        return Err(ProxyError::Ipc {
            message: format!("fetch frame exceeds limit ({})", body.len()),
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| ProxyError::Ipc {
        message: "fetch frame length overflow".to_string(),
    })?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&body);

    let mut offset = 0usize;
    let mut pending_fd = fd;
    while offset < frame.len() {
        let iov = IoSlice::new(&frame[offset..]);
        let mut iov_arr = [iov];
        // SAFETY: `cmsg_space` returns the exact aligned byte count for one RawFd.
        let mut cmsg_buf =
            vec![0u8; unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize];

        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov_arr.as_mut_ptr().cast::<libc::iovec>();
        msg.msg_iovlen = 1;

        if let Some(raw_fd) = pending_fd {
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_buf.len();
            // SAFETY: `msg_control` is sized via `CMSG_SPACE(sizeof(RawFd))`.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                if !cmsg.is_null() {
                    (*cmsg).cmsg_level = libc::SOL_SOCKET;
                    (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                    (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize;
                    std::ptr::copy_nonoverlapping(
                        (&raw const raw_fd).cast::<u8>(),
                        libc::CMSG_DATA(cmsg),
                        std::mem::size_of::<RawFd>(),
                    );
                }
            }
        }

        // SAFETY: `stream` is a valid Unix socket and `msg` points to live slices.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ProxyError::Ipc {
                message: format!("sendmsg fetch frame: {err}"),
            });
        }
        if sent == 0 {
            return Err(ProxyError::Ipc {
                message: "sendmsg returned 0 bytes".to_string(),
            });
        }
        pending_fd = None;
        offset += sent as usize;
    }

    Ok(())
}

pub(crate) fn recv_frame_with_optional_fd(
    stream: &StdUnixStream,
) -> Result<(Value, Option<OwnedFd>), ProxyError> {
    let mut hdr = [0u8; 4];
    let mut received_fd: Option<OwnedFd> = None;
    recv_exact_with_fd(stream, &mut hdr, &mut received_fd)?;

    let len = u32::from_be_bytes(hdr) as usize;
    if len > MAX_FETCH_IPC_FRAME_BYTES {
        return Err(ProxyError::Ipc {
            message: format!("fetch frame exceeds limit ({len})"),
        });
    }
    let mut body = vec![0u8; len];
    recv_exact_with_fd(stream, &mut body, &mut received_fd)?;

    let val: Value = serde_json::from_slice(&body).map_err(|err| ProxyError::Ipc {
        message: format!("decode fetch JSON: {err}"),
    })?;
    Ok((val, received_fd))
}

fn recv_exact_with_fd(
    stream: &StdUnixStream,
    buf: &mut [u8],
    fd_out: &mut Option<OwnedFd>,
) -> Result<(), ProxyError> {
    let mut offset = 0usize;
    let cmsg_hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((MAX_CMSG_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize;

    while offset < buf.len() {
        let mut iov = [IoSliceMut::new(&mut buf[offset..])];
        let mut cmsg_buf = vec![0u8; cmsg_space];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov.as_mut_ptr().cast::<libc::iovec>();
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_buf.len();

        // SAFETY: `stream` is valid and `msg` points to live buffers.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ProxyError::Ipc {
                message: format!("recvmsg fetch frame: {err}"),
            });
        }
        if n == 0 {
            return Err(ProxyError::Ipc {
                message: "unexpected EOF on fetch socket".to_string(),
            });
        }

        // Wrap EVERY received SCM_RIGHTS descriptor in `OwnedFd` before
        // checking `MSG_CTRUNC` or multi-FD violations so zero FDs ever leak.
        let mut received_fds: Vec<OwnedFd> = Vec::new();
        // SAFETY: `msg` was populated by `recvmsg` and `cmsg_len` is kernel-bounded
        // within `cmsg_buf`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let payload_len = (*cmsg).cmsg_len.saturating_sub(cmsg_hdr_len);
                    let fd_count = payload_len / std::mem::size_of::<RawFd>();
                    let data_ptr = libc::CMSG_DATA(cmsg);
                    for idx in 0..fd_count {
                        let mut raw_fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                            (&raw mut raw_fd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        if raw_fd >= 0 {
                            received_fds.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            // Dropping `received_fds` closes every descriptor cleanly.
            return Err(ProxyError::Ipc {
                message: "SCM_RIGHTS control message truncated (MSG_CTRUNC)".to_string(),
            });
        }

        let total_fds = received_fds.len() + usize::from(fd_out.is_some());
        if total_fds > 1 {
            // Dropping `received_fds` closes all extra descriptors cleanly.
            return Err(ProxyError::Ipc {
                message: format!("received {total_fds} SCM_RIGHTS descriptors, expected at most 1"),
            });
        }
        if let Some(fd) = received_fds.into_iter().next() {
            *fd_out = Some(fd);
        }

        offset += n as usize;
    }
    Ok(())
}
