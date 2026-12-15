//! `AF_UNIX` framing, `SCM_RIGHTS` descriptor handover, and `SO_PEERCRED`
//! verification powered by `rustix::net` with a narrow `getsockopt` wrapper
//! for cross-PID-namespace `SO_PEERCRED` safety.

use std::ffi::c_void;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use terrane_core::base::Digest;

use crate::codec::{
    CacheRequest, CacheResponse, SealerRequest, SealerResponse, decode_cache_request,
    decode_cache_response, decode_sealer_request, decode_sealer_response, encode_cache_request,
    encode_cache_response, encode_sealer_request, encode_sealer_response,
};
use crate::error::IpcError;

/// Maximum permitted length in bytes of a single canonical CBOR IPC frame (1 MiB).
pub const MAX_IPC_FRAME: usize = 1024 * 1024;

/// Maximum number of content digests sent in one `AcquireLease`, `ExtendLease`,
/// or `RenewLease` frame (~573 KiB CBOR, safely under [`MAX_IPC_FRAME`]).
pub const LEASE_BATCH_KEYS: usize = 16_384;

/// Outcome returned by [`renew_cache_lease`] and [`renew_cache_lease_at_socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRenewal {
    /// Total deduplicated key count pinned by the lease after renewal.
    pub key_count: u64,
    /// Resulting monotonic lease expiry timestamp in whole seconds.
    pub expiry: u64,
}

/// Decoded IPC frame payload paired with an optional `SCM_RIGHTS` descriptor.
pub type ReceivedFrame = (Vec<u8>, Option<OwnedFd>);

/// Poll interval (100 ms) used by shutdown-aware blocking receives so an idle
/// connection wakes promptly when a shutdown flag flips even without `EINTR`.
const SHUTDOWN_POLL_TIMEOUT_NS: i64 = 100_000_000;

/// Peer identity returned by Linux `SO_PEERCRED` on an `AF_UNIX` socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    /// Peer process ID (`0` if the kernel did not report a PID, e.g. across
    /// PID namespaces).
    pub pid: u32,
    /// Effective peer user ID at socket connect time.
    pub uid: u32,
    /// Effective peer group ID at socket connect time.
    pub gid: u32,
}

/// Linux `struct ucred` layout returned by `getsockopt(SOL_SOCKET, SO_PEERCRED)`.
#[repr(C)]
struct LinuxUCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "linux")]
const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "linux")]
const SO_PEERCRED: i32 = 17;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> i32;
}

/// Reads Linux `SO_PEERCRED` peer credentials from an `AF_UNIX` descriptor.
///
/// Reads raw `struct ucred` directly via `getsockopt(SOL_SOCKET, SO_PEERCRED)`
/// rather than assuming `pid != 0`, avoiding undefined behavior when the kernel
/// reports `pid == 0` across PID namespaces.
///
/// # Errors
///
/// Returns [`IpcError::Io`] if `getsockopt(SO_PEERCRED)` fails or returns a
/// short credential structure.
pub fn peer_credentials(fd: BorrowedFd<'_>) -> Result<PeerCredentials, IpcError> {
    let mut cred = MaybeUninit::<LinuxUCred>::uninit();
    let expected_len = size_of::<LinuxUCred>() as u32;
    let mut optlen = expected_len;

    // SAFETY: `fd` is a valid open socket descriptor for the duration of this
    // call; `cred` is writable storage of `size_of::<LinuxUCred>()` bytes and
    // `optlen` holds its exact length. The kernel initializes `cred` on `rc == 0`
    // and writes back the populated length into `optlen`.
    let rc = unsafe {
        getsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            cred.as_mut_ptr().cast::<c_void>(),
            &mut optlen,
        )
    };
    if rc != 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if optlen != expected_len {
        return Err(IpcError::Io(io::Error::other(
            "getsockopt(SO_PEERCRED) returned unexpected struct ucred size",
        )));
    }
    // SAFETY: `getsockopt` succeeded and wrote exactly `size_of::<LinuxUCred>()` bytes.
    let cred = unsafe { cred.assume_init() };
    let pid = u32::try_from(cred.pid).unwrap_or(0);
    Ok(PeerCredentials {
        pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Verifies that the connected peer on `stream` has effective UID `expected_uid`.
///
/// # Errors
///
/// Returns [`IpcError::UnauthorizedPeerUid`] if the peer UID differs, or
/// [`IpcError::Io`] if `SO_PEERCRED` fails.
pub fn verify_peer_uid(
    stream: &UnixStream,
    expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    verify_peer_uid_fd(stream.as_fd(), expected_uid)
}

/// Verifies that the connected peer on `fd` has effective UID `expected_uid`.
///
/// # Errors
///
/// Returns [`IpcError::UnauthorizedPeerUid`] if the peer UID differs, or
/// [`IpcError::Io`] if `SO_PEERCRED` fails.
pub fn verify_peer_uid_fd(
    fd: BorrowedFd<'_>,
    expected_uid: u32,
) -> Result<PeerCredentials, IpcError> {
    let creds = peer_credentials(fd)?;
    if creds.uid != expected_uid {
        return Err(IpcError::UnauthorizedPeerUid {
            expected: expected_uid,
            actual: creds.uid,
        });
    }
    Ok(creds)
}

/// Performs one non-blocking or blocking `sendmsg` step with an optional
/// `SCM_RIGHTS` descriptor.
///
/// Intended for both synchronous loops and `tokio::net::UnixStream::try_io`.
///
/// # Errors
///
/// Returns an `io::Error` (including `ErrorKind::WouldBlock` on non-blocking
/// sockets) if `sendmsg` fails.
pub fn try_send_with_fd(
    sock: BorrowedFd<'_>,
    data: &[u8],
    attached_fd: Option<BorrowedFd<'_>>,
) -> io::Result<usize> {
    let slices = [IoSlice::new(data)];
    if let Some(fd) = attached_fd {
        let fds = [fd];
        let mut cmsg_buf = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut cmsg_buf);
        let pushed = ancillary.push(SendAncillaryMessage::ScmRights(&fds));
        if !pushed {
            return Err(io::Error::other("SCM_RIGHTS buffer too small"));
        }
        sendmsg(sock, &slices, &mut ancillary, SendFlags::NOSIGNAL).map_err(io::Error::from)
    } else {
        let mut empty = SendAncillaryBuffer::default();
        sendmsg(sock, &slices, &mut empty, SendFlags::NOSIGNAL).map_err(io::Error::from)
    }
}

/// Performs one non-blocking or blocking `recvmsg` step, draining any
/// `SCM_RIGHTS` descriptors received with `MSG_CMSG_CLOEXEC`.
///
/// Returns `(bytes_read, received_fds, ctrunc_flag)`.
///
/// # Errors
///
/// Returns an `io::Error` (including `ErrorKind::WouldBlock` on non-blocking
/// sockets) if `recvmsg` fails.
pub fn try_recv_with_fds(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, Vec<OwnedFd>, bool)> {
    let mut cmsg_buf = [MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_buf);
    let mut slices = [IoSliceMut::new(buf)];
    let msg = recvmsg(sock, &mut slices, &mut ancillary, RecvFlags::CMSG_CLOEXEC)
        .map_err(io::Error::from)?;
    let truncated = msg.flags.contains(ReturnFlags::CTRUNC);
    let mut fds = Vec::new();
    for cmsg in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = cmsg {
            fds.extend(rights);
        }
    }
    Ok((msg.bytes, fds, truncated))
}

fn send_all_blocking(
    sock: BorrowedFd<'_>,
    mut data: &[u8],
    mut attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    while !data.is_empty() {
        match try_send_with_fd(sock, data, attached_fd) {
            Ok(0) => return Err(IpcError::UnexpectedEof),
            Ok(written) => {
                data = &data[written..];
                attached_fd = None;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(IpcError::Io(err)),
        }
    }
    Ok(())
}

fn wait_readable_until(sock: BorrowedFd<'_>, shutdown: &AtomicBool) -> Result<bool, IpcError> {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: SHUTDOWN_POLL_TIMEOUT_NS,
    };
    loop {
        if shutdown.load(Ordering::Acquire) {
            return Ok(false);
        }
        let mut fds = [PollFd::new(&sock, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => continue,
            Ok(_) => return Ok(true),
            Err(errno) => return Err(IpcError::Io(io::Error::from(errno))),
        }
    }
}

fn recv_exact_blocking_until(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
    eof_clean_at_start: bool,
    max_fds: usize,
    existing_fds: usize,
    shutdown: Option<&AtomicBool>,
) -> Result<Option<Vec<OwnedFd>>, IpcError> {
    let mut offset = 0usize;
    let mut collected_fds = Vec::new();

    while offset < buf.len() {
        if let Some(flag) = shutdown
            && !wait_readable_until(sock, flag)?
        {
            drop(collected_fds);
            if offset == 0 && eof_clean_at_start {
                return Ok(None);
            }
            return Err(IpcError::UnexpectedEof);
        }

        match try_recv_with_fds(sock, &mut buf[offset..]) {
            Ok((0, fds, _)) => {
                drop(fds);
                drop(collected_fds);
                if offset == 0 && eof_clean_at_start {
                    return Err(IpcError::Eof);
                }
                return Err(IpcError::UnexpectedEof);
            }
            Ok((read, fds, truncated)) => {
                if truncated {
                    drop(fds);
                    drop(collected_fds);
                    return Err(IpcError::AncillaryTruncated);
                }
                let total_fds = existing_fds
                    .saturating_add(collected_fds.len())
                    .saturating_add(fds.len());
                if total_fds > max_fds {
                    // Close excess fds immediately to prevent EMFILE FD-exhaustion DoS.
                    drop(fds);
                    drop(collected_fds);
                    return Err(IpcError::UnexpectedDescriptorCount {
                        expected: max_fds,
                        actual: total_fds,
                    });
                }
                collected_fds.extend(fds);
                offset += read;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                if shutdown.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                    drop(collected_fds);
                    if offset == 0 && eof_clean_at_start {
                        return Ok(None);
                    }
                    return Err(IpcError::UnexpectedEof);
                }
                continue;
            }
            Err(err) => return Err(IpcError::Io(err)),
        }
    }

    Ok(Some(collected_fds))
}

fn recv_exact_blocking(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
    eof_clean_at_start: bool,
    max_fds: usize,
    existing_fds: usize,
) -> Result<Vec<OwnedFd>, IpcError> {
    match recv_exact_blocking_until(sock, buf, eof_clean_at_start, max_fds, existing_fds, None)? {
        Some(fds) => Ok(fds),
        None => Err(IpcError::Eof),
    }
}

/// Sends one length-prefixed canonical CBOR frame with an optional `SCM_RIGHTS`
/// descriptor over a blocking `AF_UNIX` stream socket.
///
/// # Errors
///
/// Returns [`IpcError::InvalidFrameLength`] if `payload` is empty or exceeds
/// [`MAX_IPC_FRAME`], or [`IpcError::Io`] on socket failure.
pub fn send_frame(
    sock: BorrowedFd<'_>,
    payload: &[u8],
    attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLength {
            len: payload.len(),
            limit: MAX_IPC_FRAME,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| IpcError::InvalidFrameLength {
        len: payload.len(),
        limit: MAX_IPC_FRAME,
    })?;
    let header = len_u32.to_be_bytes();
    send_all_blocking(sock, &header, attached_fd)?;
    send_all_blocking(sock, payload, None)?;
    Ok(())
}

/// Receives one length-prefixed canonical CBOR frame and at most `max_fds`
/// (clamped to `0` or `1`) `SCM_RIGHTS` descriptors from a blocking `AF_UNIX`
/// stream socket, enforcing the descriptor ceiling incrementally on every
/// `recvmsg` call so excess descriptors are closed immediately.
///
/// # Errors
///
/// Returns [`IpcError::Eof`] if the peer closed cleanly before sending a frame,
/// [`IpcError::InvalidFrameLength`] if the header exceeds [`MAX_IPC_FRAME`],
/// [`IpcError::AncillaryTruncated`] on `MSG_CTRUNC`,
/// [`IpcError::UnexpectedDescriptorCount`] as soon as total received fds exceed
/// `max_fds`, or [`IpcError::Io`] on socket failure.
pub fn recv_frame_with_max_fds(
    sock: BorrowedFd<'_>,
    max_fds: usize,
) -> Result<(Vec<u8>, Option<OwnedFd>), IpcError> {
    let limit = max_fds.min(1);
    let mut header = [0u8; 4];
    let mut fds = recv_exact_blocking(sock, &mut header, true, limit, 0)?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLength {
            len,
            limit: MAX_IPC_FRAME,
        });
    }
    let mut payload = vec![0u8; len];
    let body_fds = recv_exact_blocking(sock, &mut payload, false, limit, fds.len())?;
    fds.extend(body_fds);
    Ok((payload, fds.pop()))
}

/// Receives one length-prefixed canonical CBOR frame and at most `max_fds`
/// (clamped to `0` or `1`) `SCM_RIGHTS` descriptors, returning `Ok(None)` if
/// `shutdown` becomes `true` while waiting at a frame boundary.
///
/// Polls `sock` with a short timeout before each read and re-checks `shutdown`
/// on `EINTR` so signal handlers (`SIGTERM`/`SIGINT`) terminate idle
/// connections cleanly.
///
/// # Errors
///
/// Returns [`IpcError::Eof`] if the peer closed cleanly before sending a frame,
/// [`IpcError::UnexpectedEof`] if the peer closed or `shutdown` arrived
/// mid-frame, [`IpcError::InvalidFrameLength`] if the header exceeds
/// [`MAX_IPC_FRAME`], [`IpcError::AncillaryTruncated`] on `MSG_CTRUNC`,
/// [`IpcError::UnexpectedDescriptorCount`] as soon as total received fds exceed
/// `max_fds`, or [`IpcError::Io`] on socket failure.
pub fn recv_frame_with_max_fds_until(
    sock: BorrowedFd<'_>,
    max_fds: usize,
    shutdown: &AtomicBool,
) -> Result<Option<ReceivedFrame>, IpcError> {
    let limit = max_fds.min(1);
    let mut header = [0u8; 4];
    let Some(mut fds) =
        recv_exact_blocking_until(sock, &mut header, true, limit, 0, Some(shutdown))?
    else {
        return Ok(None);
    };
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_IPC_FRAME {
        return Err(IpcError::InvalidFrameLength {
            len,
            limit: MAX_IPC_FRAME,
        });
    }
    let mut payload = vec![0u8; len];
    let Some(body_fds) =
        recv_exact_blocking_until(sock, &mut payload, false, limit, fds.len(), Some(shutdown))?
    else {
        return Err(IpcError::UnexpectedEof);
    };
    fds.extend(body_fds);
    Ok(Some((payload, fds.pop())))
}

/// Receives one length-prefixed canonical CBOR frame and up to one `SCM_RIGHTS`
/// descriptor from a blocking `AF_UNIX` stream socket.
///
/// # Errors
///
/// Returns [`IpcError::Eof`] if the peer closed cleanly before sending a frame,
/// [`IpcError::InvalidFrameLength`] if the header exceeds [`MAX_IPC_FRAME`],
/// [`IpcError::AncillaryTruncated`] on `MSG_CTRUNC`,
/// [`IpcError::UnexpectedDescriptorCount`] if more than one descriptor arrived,
/// or [`IpcError::Io`] on socket failure.
pub fn recv_frame(sock: BorrowedFd<'_>) -> Result<(Vec<u8>, Option<OwnedFd>), IpcError> {
    recv_frame_with_max_fds(sock, 1)
}

/// Sends a [`SealerRequest`] (with an attached fd when `Seal`) over `sock`.
///
/// # Errors
///
/// Returns [`IpcError`] if descriptor presence mismatches the request variant,
/// CBOR encoding fails, or socket I/O fails.
pub fn send_sealer_request(
    sock: BorrowedFd<'_>,
    req: &SealerRequest,
    attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    let expected = usize::from(req.expects_fd());
    let actual = usize::from(attached_fd.is_some());
    if expected != actual {
        return Err(IpcError::UnexpectedDescriptorCount { expected, actual });
    }
    let bytes = encode_sealer_request(req)?;
    send_frame(sock, &bytes, attached_fd)
}

/// Receives a [`SealerRequest`] and validates its attached `SCM_RIGHTS` fd.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, framing/CBOR error, or descriptor count mismatch.
pub fn recv_sealer_request(
    sock: BorrowedFd<'_>,
) -> Result<(SealerRequest, Option<OwnedFd>), IpcError> {
    let (bytes, fd) = recv_frame(sock)?;
    let req = decode_sealer_request(&bytes)?;
    let expected = usize::from(req.expects_fd());
    let actual = usize::from(fd.is_some());
    if expected != actual {
        return Err(IpcError::UnexpectedDescriptorCount { expected, actual });
    }
    Ok((req, fd))
}

/// Receives a [`SealerRequest`] and validates its attached `SCM_RIGHTS` fd,
/// returning `Ok(None)` if `shutdown` becomes `true` while waiting for the next
/// frame on an idle connection.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, mid-frame shutdown, framing/CBOR error, or
/// descriptor count mismatch.
pub fn recv_sealer_request_until(
    sock: BorrowedFd<'_>,
    shutdown: &AtomicBool,
) -> Result<Option<(SealerRequest, Option<OwnedFd>)>, IpcError> {
    let Some((bytes, fd)) = recv_frame_with_max_fds_until(sock, 1, shutdown)? else {
        return Ok(None);
    };
    let req = decode_sealer_request(&bytes)?;
    let expected = usize::from(req.expects_fd());
    let actual = usize::from(fd.is_some());
    if expected != actual {
        return Err(IpcError::UnexpectedDescriptorCount { expected, actual });
    }
    Ok(Some((req, fd)))
}

/// Sends a [`SealerResponse`] over `sock`.
///
/// # Errors
///
/// Returns [`IpcError`] on CBOR encoding or socket I/O failure.
pub fn send_sealer_response(sock: BorrowedFd<'_>, resp: &SealerResponse) -> Result<(), IpcError> {
    let bytes = encode_sealer_response(resp)?;
    send_frame(sock, &bytes, None)
}

/// Receives a [`SealerResponse`] from `sock`, rejecting any unexpected fd.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, framing/CBOR error, or stray descriptor.
pub fn recv_sealer_response(sock: BorrowedFd<'_>) -> Result<SealerResponse, IpcError> {
    let (bytes, _) = recv_frame_with_max_fds(sock, 0)?;
    decode_sealer_response(&bytes)
}

/// Sends a [`CacheRequest`] over `sock`.
///
/// # Errors
///
/// Returns [`IpcError`] on CBOR encoding or socket I/O failure.
pub fn send_cache_request(sock: BorrowedFd<'_>, req: &CacheRequest) -> Result<(), IpcError> {
    let bytes = encode_cache_request(req)?;
    send_frame(sock, &bytes, None)
}

/// Receives a [`CacheRequest`] from `sock`, rejecting any unexpected fd.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, framing/CBOR error, or stray descriptor.
pub fn recv_cache_request(sock: BorrowedFd<'_>) -> Result<CacheRequest, IpcError> {
    let (bytes, _) = recv_frame_with_max_fds(sock, 0)?;
    decode_cache_request(&bytes)
}

/// Sends a [`CacheResponse`] (with an attached fd when `SealedOpened`) over `sock`.
///
/// # Errors
///
/// Returns [`IpcError`] if descriptor presence mismatches the response variant,
/// CBOR encoding fails, or socket I/O fails.
pub fn send_cache_response(
    sock: BorrowedFd<'_>,
    resp: &CacheResponse,
    attached_fd: Option<BorrowedFd<'_>>,
) -> Result<(), IpcError> {
    let expected = usize::from(resp.expects_fd());
    let actual = usize::from(attached_fd.is_some());
    if expected != actual {
        return Err(IpcError::UnexpectedDescriptorCount { expected, actual });
    }
    let bytes = encode_cache_response(resp)?;
    send_frame(sock, &bytes, attached_fd)
}

/// Receives a [`CacheResponse`] and validates its attached `SCM_RIGHTS` fd.
///
/// # Errors
///
/// Returns [`IpcError`] on EOF, framing/CBOR error, or descriptor count mismatch.
pub fn recv_cache_response(
    sock: BorrowedFd<'_>,
) -> Result<(CacheResponse, Option<OwnedFd>), IpcError> {
    let (bytes, fd) = recv_frame(sock)?;
    let resp = decode_cache_response(&bytes)?;
    let expected = usize::from(resp.expects_fd());
    let actual = usize::from(fd.is_some());
    if expected != actual {
        return Err(IpcError::UnexpectedDescriptorCount { expected, actual });
    }
    Ok((resp, fd))
}

/// Renews an existing live `terrane-cached` lease over `sock`, optionally
/// updating its expiry (`ttl_secs`) and either replacing (`replace_keys = true`)
/// or appending (`replace_keys = false`) its pinned key set.
///
/// Automatically paginates key sets larger than [`LEASE_BATCH_KEYS`] across
/// multiple `RenewLease` frames: the first frame applies `replace_keys` and
/// `ttl_secs`, and any subsequent frames append the remaining keys with
/// `replace_keys = false` and `ttl_secs = None`.
///
/// # Errors
///
/// Returns [`IpcError::Remote`] if `terrane-cached` rejects the renewal (for
/// example due to an unauthorized UID, expired lease, or invalid TTL),
/// [`IpcError::InvalidMessage`] on an unexpected response variant, or
/// [`IpcError`] on transport/CBOR failure.
pub fn renew_cache_lease(
    sock: BorrowedFd<'_>,
    lease_id: u64,
    keys: &[Digest],
    ttl_secs: Option<u64>,
    replace_keys: bool,
) -> Result<LeaseRenewal, IpcError> {
    let mut chunks = keys.chunks(LEASE_BATCH_KEYS);
    let first_batch = chunks.next().unwrap_or(&[]);

    let send_one = |batch: &[Digest],
                    batch_ttl: Option<u64>,
                    batch_replace: bool|
     -> Result<LeaseRenewal, IpcError> {
        let req = CacheRequest::RenewLease {
            lease_id,
            keys: batch.to_vec(),
            ttl_secs: batch_ttl,
            replace_keys: batch_replace,
        };
        send_cache_request(sock, &req)?;
        let (resp, _) = recv_cache_response(sock)?;
        match resp {
            CacheResponse::LeaseRenewed {
                key_count, expiry, ..
            } => Ok(LeaseRenewal { key_count, expiry }),
            CacheResponse::Error { code, message } => Err(IpcError::Remote { code, message }),
            _ => Err(IpcError::InvalidMessage {
                detail: "unexpected CacheResponse for RenewLease",
            }),
        }
    };

    let mut renewal = send_one(first_batch, ttl_secs, replace_keys)?;
    for batch in chunks {
        renewal = send_one(batch, None, false)?;
    }
    Ok(renewal)
}

/// Connects to `terrane-cached` at `socket_path` and calls
/// [`renew_cache_lease`].
///
/// # Errors
///
/// Returns [`IpcError::Io`] if connecting to `socket_path` fails, or any error
/// returned by [`renew_cache_lease`].
pub fn renew_cache_lease_at_socket(
    socket_path: &Path,
    lease_id: u64,
    keys: &[Digest],
    ttl_secs: Option<u64>,
    replace_keys: bool,
) -> Result<LeaseRenewal, IpcError> {
    let stream = UnixStream::connect(socket_path)?;
    renew_cache_lease(stream.as_fd(), lease_id, keys, ttl_secs, replace_keys)
}

#[allow(dead_code)]
fn _errno_check(e: Errno) -> io::Error {
    io::Error::from(e)
}
