//! Per-request execution context, audit helpers, and sandbox lock/authz guards.
//!
//! Deduplicates the `lock -> load -> observe -> authorize -> transition`
//! prologue shared by sandbox-targeted daemon handlers while preserving exact
//! wire replies, audit records, and lock acquisition order.

use std::collections::BTreeMap;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::Path;

use aos_sandbox_core::authz::{AuthzPolicy, Peer, Response, is_admin, may_operate};
use aos_sandbox_core::host_policy::{HostPolicy, Refusal};
use aos_sandbox_core::layout::{Item, unit};
use aos_sandbox_core::lifecycle::{Op, Phase, next};
use aos_sandbox_core::report::{AuditRecord, observe_phase};
use aos_sandbox_core::spec::{AttachSource, Problem, Spec, Target};
use aos_sandbox_core::wire::WireResult;
use serde_json::{Value, json};

use crate::audit::write_audit;
use crate::ipc::write_json_frame;
use crate::state::{LoadedSandbox, load_sandbox};
use crate::sys::{FileLock, PeerCred, lookup_user};
use crate::systemd::{ObservedUnit, SystemdClient};

use super::DaemonConfig;

/// Thin wrapper around the daemon's `aos-audit` journald socket path.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditLogger<'a> {
    socket_path: &'a Path,
}

impl<'a> AuditLogger<'a> {
    /// Creates an audit logger bound to `socket_path`.
    #[must_use]
    pub(crate) const fn new(socket_path: &'a Path) -> Self {
        Self { socket_path }
    }

    /// Writes `record` to the configured `aos-audit` socket.
    ///
    /// # Errors
    /// Returns an I/O error if the audit socket rejects or cannot receive the record.
    pub(crate) fn write(&self, record: &AuditRecord) -> io::Result<()> {
        write_audit(self.socket_path, record)
    }

    /// Writes `record`, returning `reply` on success or `unavailable` on failure.
    #[must_use]
    pub(crate) fn audit_and_reply(&self, record: AuditRecord, reply: Value) -> Value {
        if self.write(&record).is_err() {
            json!({"version": 1, "result": "unavailable"})
        } else {
            reply
        }
    }
}

/// Locking discipline for sandbox-scoped daemon handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockMode {
    /// Do not acquire a per-sandbox directory lock (`wait`, `logs`, `snapshots`).
    None,
    /// Acquire a shared flock on the sandbox directory (`status`, `access`, `sessions`).
    Shared,
    /// Acquire an exclusive flock on the sandbox directory.
    Exclusive,
}

/// Sandbox state and held lock returned after passing load and authorization checks.
pub(crate) struct AuthorizedSandbox {
    /// Held per-sandbox lock guard (`None` when [`LockMode::None`] was requested).
    pub(crate) _lock: Option<FileLock>,
    /// Loaded persistent sandbox metadata, spec, and access grants.
    pub(crate) sbx: LoadedSandbox,
    /// Live systemd unit state and cgroup resource counters.
    pub(crate) obs: ObservedUnit,
    /// Observed lifecycle phase of the sandbox.
    pub(crate) phase: Phase,
}

/// Unforgeable origin of a daemon RPC connection determined strictly by the
/// listening Unix socket that accepted the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallerOrigin {
    /// Connection arrived on the global host-only `/run/aos-sandbox/daemon.sock`.
    Host,
    /// Connection arrived on `/run/aos-sandbox/<parent_id>/child.sock` mounted
    /// at `/run/host/sandbox.sock` inside sandbox `parent_id`.
    Sandbox {
        /// Owning parent sandbox identifier.
        parent_id: u64,
    },
}

/// Shared immutable context carried across every handler for one client request.
pub(crate) struct RequestCtx<'a> {
    /// Daemon runtime paths and helper binary configuration.
    pub(crate) config: &'a DaemonConfig,
    /// Loaded and validated host policy for this request.
    pub(crate) policy: &'a HostPolicy,
    /// Derived authorization policy for peer permission checks.
    pub(crate) authz_pol: AuthzPolicy,
    /// Raw kernel `SO_PEERCRED` identity for the connected client.
    pub(crate) cred: PeerCred,
    /// Resolved host peer (UID + primary and supplementary groups).
    pub(crate) peer: Peer,
    /// Resolved home directory of the connecting host peer.
    pub(crate) peer_home: String,
    /// Structured audit logger pointing at the daemon's audit socket.
    pub(crate) audit: AuditLogger<'a>,
    /// Shared systemd D-Bus client.
    pub(crate) systemd: &'a SystemdClient,
    /// Raw decoded JSON request frame for optional extension fields.
    pub(crate) raw_req: &'a Value,
    /// Unforgeable socket-bound caller origin (`Host` vs `Sandbox { parent_id }`).
    pub(crate) origin: CallerOrigin,
}

impl<'a> RequestCtx<'a> {
    /// Constructs a request context from validated connection state.
    #[must_use]
    pub(crate) fn new(
        config: &'a DaemonConfig,
        policy: &'a HostPolicy,
        cred: PeerCred,
        peer: Peer,
        peer_home: String,
        systemd: &'a SystemdClient,
        raw_req: &'a Value,
    ) -> Self {
        Self::with_origin(
            config,
            policy,
            cred,
            peer,
            peer_home,
            systemd,
            raw_req,
            CallerOrigin::Host,
        )
    }

    /// Constructs a request context with an explicit socket-bound [`CallerOrigin`].
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub(crate) fn with_origin(
        config: &'a DaemonConfig,
        policy: &'a HostPolicy,
        cred: PeerCred,
        peer: Peer,
        peer_home: String,
        systemd: &'a SystemdClient,
        raw_req: &'a Value,
        origin: CallerOrigin,
    ) -> Self {
        Self {
            config,
            policy,
            authz_pol: policy.authz_policy(),
            cred,
            peer,
            peer_home,
            audit: AuditLogger::new(&config.audit_socket),
            systemd,
            raw_req,
            origin,
        }
    }

    /// Writes an audit record and sends `reply` (or `unavailable` if auditing failed).
    pub(crate) fn audit_and_send(
        &self,
        stream: &mut UnixStream,
        record: AuditRecord,
        reply: Value,
    ) {
        let frame = self.audit.audit_and_reply(record, reply);
        let _ = write_json_frame(stream, &frame);
    }

    /// Writes a simple decision audit record and sends `{"version": 1, "result": ...}`.
    pub(crate) fn send_simple_audited(
        &self,
        stream: &mut UnixStream,
        verb: &str,
        sandbox: Option<u64>,
        result: WireResult,
    ) {
        self.audit_and_send(
            stream,
            AuditRecord {
                verb: verb.to_string(),
                sandbox,
                peer_uid: self.peer.uid,
                peer_pid: self.cred.pid,
                result,
                created: None,
                detail: None,
            },
            json!({"version": 1, "result": result.name()}),
        );
    }

    /// Audits a successful decision prior to performing side effects.
    ///
    /// Returns `true` when the audit record was delivered, or writes an
    /// `unavailable` frame and returns `false` so the caller aborts without mutating.
    pub(crate) fn audit_ok_or_unavailable(
        &self,
        stream: &mut UnixStream,
        verb: &str,
        sandbox: Option<u64>,
        created: Option<u64>,
        detail: Option<String>,
    ) -> bool {
        let record = AuditRecord {
            verb: verb.to_string(),
            sandbox,
            peer_uid: self.peer.uid,
            peer_pid: self.cred.pid,
            result: WireResult::Decided(Response::Ok),
            created,
            detail,
        };
        if self.audit.write(&record).is_err() {
            let _ = write_json_frame(stream, &json!({"version": 1, "result": "unavailable"}));
            return false;
        }
        true
    }

    /// Audits and sends a spec validation `invalid` response with serialized `problems`.
    pub(crate) fn audit_problems(
        &self,
        stream: &mut UnixStream,
        verb: &str,
        sandbox: Option<u64>,
        problems: &[Problem],
    ) {
        self.audit_and_send(
            stream,
            AuditRecord {
                verb: verb.to_string(),
                sandbox,
                peer_uid: self.peer.uid,
                peer_pid: self.cred.pid,
                result: WireResult::Invalid,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "invalid",
                "problems": problems.iter().map(Problem::to_json).collect::<Vec<_>>(),
            }),
        );
    }

    /// Audits and sends a policy `refused` response with serialized `refusals`.
    pub(crate) fn audit_refusals(
        &self,
        stream: &mut UnixStream,
        verb: &str,
        sandbox: Option<u64>,
        refusals: &[Refusal],
    ) {
        self.audit_and_send(
            stream,
            AuditRecord {
                verb: verb.to_string(),
                sandbox,
                peer_uid: self.peer.uid,
                peer_pid: self.cred.pid,
                result: WireResult::Refused,
                created: None,
                detail: None,
            },
            json!({
                "version": 1,
                "result": "refused",
                "refusals": refusals.iter().map(Refusal::to_json).collect::<Vec<_>>(),
            }),
        );
    }

    /// Acquires the requested sandbox lock, loads persistent state, and observes
    /// the live systemd unit without checking operation authorization.
    ///
    /// Returns `Ok(None)` after sending an audited `notFound` reply when the
    /// sandbox directory or metadata does not exist.
    pub(crate) async fn lock_and_load(
        &self,
        id: u64,
        verb: &str,
        lock_mode: LockMode,
        stream: &mut UnixStream,
    ) -> Result<Option<AuthorizedSandbox>, String> {
        let lock = match lock_mode {
            LockMode::None => None,
            LockMode::Shared => {
                let Some(guard) =
                    FileLock::lock_existing_dir_shared(Path::new(&Item::Lock.path(id)))
                        .map_err(|e| format!("lock {id}: {e}"))?
                else {
                    self.send_simple_audited(
                        stream,
                        verb,
                        Some(id),
                        WireResult::Decided(Response::NotFound),
                    );
                    return Ok(None);
                };
                Some(guard)
            }
            LockMode::Exclusive => {
                let Some(guard) =
                    FileLock::lock_existing_dir_exclusive(Path::new(&Item::Lock.path(id)))
                        .map_err(|e| format!("lock {id}: {e}"))?
                else {
                    self.send_simple_audited(
                        stream,
                        verb,
                        Some(id),
                        WireResult::Decided(Response::NotFound),
                    );
                    return Ok(None);
                };
                Some(guard)
            }
        };

        let Some(sbx) = load_sandbox(id).map_err(|e| format!("load {id}: {e}"))? else {
            self.send_simple_audited(
                stream,
                verb,
                Some(id),
                WireResult::Decided(Response::NotFound),
            );
            return Ok(None);
        };

        let obs = self.systemd.observe_unit(&unit(id)).await;
        let phase = observe_phase(true, obs.unit_state());
        Ok(Some(AuthorizedSandbox {
            _lock: lock,
            sbx,
            obs,
            phase,
        }))
    }

    /// Locks, loads, observes, authorizes `op`, and optionally verifies the
    /// lifecycle phase transition for sandbox `id`.
    ///
    /// On `NotFound`, `Denied`, or `Rejected`, emits the corresponding audited
    /// reply and returns `Ok(None)`.
    pub(crate) async fn lock_and_authorize(
        &self,
        id: u64,
        verb: &str,
        op: Op,
        lock_mode: LockMode,
        check_transition: bool,
        stream: &mut UnixStream,
    ) -> Result<Option<AuthorizedSandbox>, String> {
        let Some(auth) = self.lock_and_load(id, verb, lock_mode, stream).await? else {
            return Ok(None);
        };

        let rec = auth.sbx.authz_record(auth.phase);
        if !may_operate(&self.authz_pol, &self.peer, &rec, op) {
            self.send_simple_audited(
                stream,
                verb,
                Some(id),
                WireResult::Decided(Response::Denied),
            );
            return Ok(None);
        }

        if check_transition && next(auth.phase, op).is_none() {
            self.send_simple_audited(
                stream,
                verb,
                Some(id),
                WireResult::Decided(Response::Rejected),
            );
            return Ok(None);
        }

        Ok(Some(auth))
    }
}

/// Evaluates host policy refusals for `spec` against the sandbox owner's credentials.
pub(crate) fn owner_refusals(
    policy: &HostPolicy,
    authz_pol: &AuthzPolicy,
    owner_uid: u32,
    spec: &Spec,
) -> Vec<Refusal> {
    let (owner_home, _, owner_groups) =
        lookup_user(owner_uid).unwrap_or_else(|_| ("/nonexistent".to_string(), 0, Vec::new()));
    let owner_peer = Peer {
        uid: owner_uid,
        groups: owner_groups,
    };
    policy.refusals(&owner_home, is_admin(authz_pol, &owner_peer), spec)
}

/// Checks that every cross-sandbox export attachment and peer allow rule in
/// `spec` references an existing sandbox owned by `owner`.
pub(crate) fn references_valid(
    existing: &BTreeMap<u64, LoadedSandbox>,
    owner: u32,
    spec: &Spec,
) -> bool {
    for att in &spec.attachments {
        if let AttachSource::Export { exporter, name } = &att.source {
            let Some(exp_sbx) = existing.get(exporter) else {
                return false;
            };
            if exp_sbx.meta.owner != owner {
                return false;
            }
            if !Path::new(&Item::Exported(name).path(*exporter)).is_dir() {
                return false;
            }
        }
    }
    for allow in &spec.network.allow {
        if let Target::Sandbox(target_id) = allow.target {
            let Some(peer_sbx) = existing.get(&target_id) else {
                return false;
            };
            if peer_sbx.meta.owner != owner {
                return false;
            }
        }
    }
    true
}
