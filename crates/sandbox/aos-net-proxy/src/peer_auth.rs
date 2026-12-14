//! Kernel-attested peer authenticators for TCP (`SO_MARK`) and Unix
//! (`SO_PEERCRED` + `SO_PEERPIDFD`/cgroupv2) sockets.
//!
//! Zero proxy credentials are ever placed inside a sandbox:
//! - On TCP over `veth`, `inet aos_sbx` stamps `0x8000_0000 | sandbox_id` onto
//!   packets arriving on `iifname "sbx<ID>"` and `net.ipv4.tcp_fwmark_accept=1`
//!   copies that mark onto the accepted child socket's `sk->sk_mark`, read here
//!   in one `getsockopt(SOL_SOCKET, SO_MARK)` call.
//! - On Unix sockets, `getsockopt(SOL_SOCKET, SO_PEERCRED)` verifies authorized
//!   host broker UIDs (`uid < MIN_UID_BASE`), or resolves sandbox callers via
//!   `SO_PEERPIDFD` + `/proc/<pid>/cgroup` (`aos-sandbox-<ID>.service`).

use std::collections::BTreeSet;
use std::fs;
use std::os::fd::{AsRawFd, BorrowedFd};

use aos_sandbox_core::host_policy::MIN_UID_BASE;
use aos_sandbox_core::net_proxy::decode_so_mark;

use super::traits::{PeerAuthenticator, PeerIdentity, ProxyError};

/// Production [`PeerAuthenticator`] combining TCP `SO_MARK` attribution and
/// Unix-socket `SO_PEERCRED` + cgroupv2 sandbox attribution.
#[derive(Debug, Clone)]
pub struct KernelPeerAuthenticator {
    /// Host UIDs authorized to call host-only broker/admin Unix sockets.
    allowed_host_uids: BTreeSet<u32>,
    /// Minimum sandbox UID base (any peer UID `>= min_sandbox_uid` is treated as
    /// a sandboxed guest, never a host broker).
    min_sandbox_uid: u32,
}

impl Default for KernelPeerAuthenticator {
    fn default() -> Self {
        Self::new([0u32], MIN_UID_BASE as u32)
    }
}

impl KernelPeerAuthenticator {
    /// Creates a [`KernelPeerAuthenticator`] trusting `allowed_host_uids` on
    /// host-only Unix sockets while refusing any UID `>= min_sandbox_uid`.
    #[must_use]
    pub fn new(allowed_host_uids: impl IntoIterator<Item = u32>, min_sandbox_uid: u32) -> Self {
        let filtered = allowed_host_uids
            .into_iter()
            .filter(|&uid| uid < min_sandbox_uid)
            .collect();
        Self {
            allowed_host_uids: filtered,
            min_sandbox_uid,
        }
    }
}

impl PeerAuthenticator for KernelPeerAuthenticator {
    fn authenticate_tcp(&self, fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError> {
        let mark = read_so_mark(fd)?;
        let Some(sandbox_id) = decode_so_mark(mark) else {
            return Err(ProxyError::PeerAuthFailed {
                reason: format!("unmarked or invalid TCP SO_MARK (0x{mark:08x})"),
            });
        };
        Ok(PeerIdentity::Sandbox(sandbox_id))
    }

    fn authenticate_unix(&self, fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError> {
        let (uid, pid) = read_so_peercred(fd)?;
        if uid >= self.min_sandbox_uid {
            if let Some(sandbox_id) = read_sandbox_id_from_cgroup(pid) {
                return Ok(PeerIdentity::Sandbox(sandbox_id));
            }
            return Err(ProxyError::PeerAuthFailed {
                reason: format!(
                    "sandbox peer uid {uid} could not be mapped to an active sandbox cgroup"
                ),
            });
        }
        if !self.allowed_host_uids.contains(&uid) {
            return Err(ProxyError::PeerAuthFailed {
                reason: format!("unauthorized host uid {uid}"),
            });
        }
        Ok(PeerIdentity::HostBroker { uid, pid })
    }
}

/// Reads the 32-bit `SO_MARK` from an accepted socket via `getsockopt(2)`.
///
/// # Errors
/// Returns [`ProxyError::PeerAuthFailed`] if `getsockopt` fails.
pub fn read_so_mark(fd: BorrowedFd<'_>) -> Result<u32, ProxyError> {
    let mut mark: libc::c_uint = 0;
    let mut len = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open socket descriptor and `mark`/`len` are valid out-pointers.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw mut mark).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(ProxyError::PeerAuthFailed {
            reason: format!("getsockopt(SO_MARK): {}", std::io::Error::last_os_error()),
        });
    }
    Ok(mark)
}

/// Reads `(uid, pid)` from a Unix socket via `getsockopt(SOL_SOCKET, SO_PEERCRED)`.
///
/// # Errors
/// Returns [`ProxyError::PeerAuthFailed`] if `getsockopt` fails or returns an invalid PID.
pub fn read_so_peercred(fd: BorrowedFd<'_>) -> Result<(u32, u32), ProxyError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open Unix socket and `cred`/`len` are valid out-pointers.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(ProxyError::PeerAuthFailed {
            reason: format!(
                "getsockopt(SO_PEERCRED): {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    let pid = u32::try_from(cred.pid).map_err(|_| ProxyError::PeerAuthFailed {
        reason: "negative peer PID from SO_PEERCRED".to_string(),
    })?;
    Ok((cred.uid, pid))
}

/// Parses `aos-sandbox-<ID>.service` out of `/proc/<pid>/cgroup`.
#[must_use]
pub fn parse_sandbox_id_from_cgroup_text(cgroup_text: &str) -> Option<u64> {
    for line in cgroup_text.lines() {
        for segment in line.split('/') {
            if let Some(rest) = segment.strip_prefix("aos-sandbox-")
                && let Some(digits) = rest.strip_suffix(".service")
                && let Ok(id) = digits.parse::<u64>()
            {
                return Some(id);
            }
        }
    }
    None
}

fn read_sandbox_id_from_cgroup(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    parse_sandbox_id_from_cgroup_text(&raw)
}
