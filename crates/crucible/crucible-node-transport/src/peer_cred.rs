//! Unix domain socket `SO_PEERCRED` verification helpers for CNP/1 endpoints.

use std::os::unix::net::UnixStream as StdUnixStream;

use crate::TransportError;

/// Authenticated kernel-supplied credentials for a connected Unix socket peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCredentials {
    /// Peer process ID when reported by the kernel.
    pub pid: Option<i32>,
    /// Peer effective user ID.
    pub uid: u32,
    /// Peer effective group ID.
    pub gid: u32,
}

/// Fail-closed authorization policy evaluated against [`PeerCredentials`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerCredPolicy {
    /// When true, the peer UID must equal the current process effective UID.
    pub require_same_uid: bool,
    /// Optional explicit allowlist of UIDs (empty means no extra allowlist beyond `require_same_uid`).
    pub allowed_uids: Vec<u32>,
    /// Optional explicit allowlist of GIDs (empty means any GID is permitted).
    pub allowed_gids: Vec<u32>,
}

impl Default for PeerCredPolicy {
    fn default() -> Self {
        Self::same_uid()
    }
}

impl PeerCredPolicy {
    /// Requires the connecting peer to share the local process effective UID.
    #[must_use]
    pub const fn same_uid() -> Self {
        Self {
            require_same_uid: true,
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
        }
    }

    /// Requires the peer UID to appear in `uids`.
    ///
    /// An empty `uids` vector fails closed for all peers when checked.
    #[must_use]
    pub fn allow_uids(uids: Vec<u32>) -> Self {
        Self {
            require_same_uid: false,
            allowed_uids: uids,
            allowed_gids: Vec::new(),
        }
    }

    /// Evaluates this policy against `peer` and the local effective UID.
    ///
    /// An unconstrained policy (`!require_same_uid`, empty `allowed_uids`, and
    /// empty `allowed_gids`) always fails closed so empty allowlists never
    /// authorize arbitrary peers.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::PeerCredentialRejected`] when the policy has
    /// no active UID/GID constraints or when `peer` fails any configured
    /// requirement.
    pub fn check(&self, peer: PeerCredentials, local_euid: u32) -> Result<(), TransportError> {
        if !self.require_same_uid && self.allowed_uids.is_empty() && self.allowed_gids.is_empty() {
            return Err(TransportError::PeerCredentialRejected {
                reason: "peer credential policy has no active UID or GID constraints".to_owned(),
            });
        }
        if self.require_same_uid && peer.uid != local_euid {
            return Err(TransportError::PeerCredentialRejected {
                reason: format!(
                    "peer uid {} does not match local effective uid {local_euid}",
                    peer.uid
                ),
            });
        }
        if !self.allowed_uids.is_empty() && !self.allowed_uids.contains(&peer.uid) {
            return Err(TransportError::PeerCredentialRejected {
                reason: format!("peer uid {} is not in allowed_uids", peer.uid),
            });
        }
        if !self.allowed_gids.is_empty() && !self.allowed_gids.contains(&peer.gid) {
            return Err(TransportError::PeerCredentialRejected {
                reason: format!("peer gid {} is not in allowed_gids", peer.gid),
            });
        }
        Ok(())
    }
}

/// Reads `SO_PEERCRED` from a blocking `SOCK_STREAM` Unix socket and checks it
/// against `policy`.
///
/// # Errors
///
/// Returns [`TransportError::Io`] if querying `SO_PEERCRED` fails, or
/// [`TransportError::PeerCredentialRejected`] if the peer is unauthorized.
pub fn verify_peer_cred_sync(
    stream: &StdUnixStream,
    policy: &PeerCredPolicy,
) -> Result<PeerCredentials, TransportError> {
    let raw = rustix::net::sockopt::socket_peercred(stream).map_err(std::io::Error::from)?;
    let creds = PeerCredentials {
        pid: Some(raw.pid.as_raw_nonzero().get()),
        uid: raw.uid.as_raw(),
        gid: raw.gid.as_raw(),
    };
    let local_euid = rustix::process::geteuid().as_raw();
    policy.check(creds, local_euid)?;
    Ok(creds)
}

/// Reads `SO_PEERCRED` from a Tokio `SOCK_STREAM` Unix socket and checks it
/// against `policy`.
///
/// # Errors
///
/// Returns [`TransportError::Io`] if querying `SO_PEERCRED` fails, or
/// [`TransportError::PeerCredentialRejected`] if the peer is unauthorized.
pub fn verify_peer_cred_async(
    stream: &tokio::net::UnixStream,
    policy: &PeerCredPolicy,
) -> Result<PeerCredentials, TransportError> {
    let raw = stream.peer_cred()?;
    let creds = PeerCredentials {
        pid: raw.pid(),
        uid: raw.uid(),
        gid: raw.gid(),
    };
    let local_euid = rustix::process::geteuid().as_raw();
    policy.check(creds, local_euid)?;
    Ok(creds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_uids_empty_fails_closed_even_for_matching_local_uid() {
        let policy = PeerCredPolicy::allow_uids(Vec::new());
        let peer = PeerCredentials {
            pid: Some(42),
            uid: 1000,
            gid: 1000,
        };
        assert!(matches!(
            policy.check(peer, 1000),
            Err(TransportError::PeerCredentialRejected { .. })
        ));
    }

    #[test]
    fn unconstrained_policy_fails_closed() {
        let policy = PeerCredPolicy {
            require_same_uid: false,
            allowed_uids: Vec::new(),
            allowed_gids: Vec::new(),
        };
        let peer = PeerCredentials {
            pid: Some(7),
            uid: 0,
            gid: 0,
        };
        assert!(matches!(
            policy.check(peer, 0),
            Err(TransportError::PeerCredentialRejected { .. })
        ));
    }

    #[test]
    fn same_uid_and_explicit_allowlists_enforce_constraints() {
        let peer = PeerCredentials {
            pid: Some(99),
            uid: 1000,
            gid: 2000,
        };

        assert!(PeerCredPolicy::same_uid().check(peer, 1000).is_ok());
        assert!(matches!(
            PeerCredPolicy::same_uid().check(peer, 1001),
            Err(TransportError::PeerCredentialRejected { .. })
        ));

        assert!(
            PeerCredPolicy::allow_uids(vec![1000])
                .check(peer, 9999)
                .is_ok()
        );
        assert!(matches!(
            PeerCredPolicy::allow_uids(vec![1001]).check(peer, 1000),
            Err(TransportError::PeerCredentialRejected { .. })
        ));

        let gid_only = PeerCredPolicy {
            require_same_uid: false,
            allowed_uids: Vec::new(),
            allowed_gids: vec![2000],
        };
        assert!(gid_only.check(peer, 9999).is_ok());
        let wrong_gid = PeerCredentials { gid: 2001, ..peer };
        assert!(matches!(
            gid_only.check(wrong_gid, 1000),
            Err(TransportError::PeerCredentialRejected { .. })
        ));
    }
}
