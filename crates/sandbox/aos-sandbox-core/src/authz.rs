//! Request authorization, role hierarchy, slot-coupled dispatch, and audit tracking.
//!
//! Mirrors `Sandbox.Authz`, `Sandbox.System`, and `Sandbox.Observe`.
//! Clients are identified exclusively by kernel-reported UID and host group
//! memberships; any UID at or above `sandbox_uids` is inside a sandbox user
//! namespace and is always denied.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::alloc::SlotTable;
use crate::lifecycle::{Op, Phase, next};

/// Kernel-reported client credentials (`SO_PEERCRED` UID + user database groups).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Client host UID.
    pub uid: u32,
    /// Host group IDs the client belongs to.
    pub groups: Vec<u32>,
}

/// Authorization policy parameters drawn from the host policy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthzPolicy {
    /// GID whose members may create sandboxes.
    pub users: u32,
    /// GID whose members hold the owner role on every sandbox.
    pub admins: u32,
    /// First host UID reserved for sandbox user namespaces.
    pub sandbox_uids: u32,
}

/// Grantable role (never reaches [`Role::Owner`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Share {
    /// Read-only access to status, logs, events, and metadata.
    Viewer,
    /// Full operational control (start, stop, exec, snapshot, fork, store updates).
    Operator,
}

impl Share {
    /// Canonical wire string for this grantable role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
        }
    }
}

/// Effective role rank on a sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Read-only observer (rank 1).
    Viewer = 1,
    /// Runtime operator (rank 2).
    Operator = 2,
    /// Sandbox owner or host administrator (rank 3).
    Owner = 3,
}

impl Role {
    /// Numeric rank matching `Sandbox.Authz.Role.rank`.
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// Target subject of an access grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// Specific host UID.
    User(u32),
    /// Specific host GID.
    Group(u32),
}

/// One entry in a sandbox's `access.json` grant list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Grant {
    /// Host user or group receiving the grant.
    pub subject: Subject,
    /// Role granted to the subject.
    pub share: Share,
}

impl Grant {
    /// Returns whether this grant applies to `peer`.
    #[must_use]
    pub fn applies(&self, peer: &Peer) -> bool {
        match self.subject {
            Subject::User(uid) => peer.uid == uid,
            Subject::Group(gid) => peer.groups.contains(&gid),
        }
    }
}

/// Persisted authorization record for one sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Immutable host UID of the sandbox owner.
    pub owner: u32,
    /// Current lifecycle phase.
    pub phase: Phase,
    /// Owner-configured grant list.
    pub access: Vec<Grant>,
}

/// Abstract daemon request for [`dispatch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Create a new sandbox with identifier `id`.
    Create(u64),
    /// Perform lifecycle operation `op` on sandbox `id`.
    Operate(u64, Op),
}

impl Command {
    /// Identifiers touched by this command.
    #[must_use]
    pub fn touches(&self) -> Vec<u64> {
        match *self {
            Self::Create(id) => vec![id],
            Self::Operate(id, Op::Fork(child)) => vec![id, child],
            Self::Operate(id, _) => vec![id],
        }
    }

    /// Identifier created by this command, if any.
    #[must_use]
    pub const fn creates(&self) -> Option<u64> {
        match *self {
            Self::Create(id) => Some(id),
            Self::Operate(_, Op::Fork(child)) => Some(child),
            Self::Operate(_, _) => None,
        }
    }

    /// Identifier removed by this command, if any.
    #[must_use]
    pub const fn removes(&self) -> Option<u64> {
        match *self {
            Self::Operate(id, Op::Remove) => Some(id),
            _ => None,
        }
    }
}

/// Authorization/state-machine response code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Response {
    /// Request succeeded.
    Ok,
    /// Caller lacks required role or group membership.
    Denied,
    /// Named sandbox does not exist.
    NotFound,
    /// Identifier or name already exists.
    Conflict,
    /// Operation not allowed in the sandbox's current lifecycle phase.
    Rejected,
    /// Host capacity, quota pool, or identifier space exhausted.
    Exhausted,
    /// Audit journal unavailable; no state changed.
    Unavailable,
}

impl Response {
    /// Canonical wire string for this response.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Denied => "denied",
            Self::NotFound => "notFound",
            Self::Conflict => "conflict",
            Self::Rejected => "rejected",
            Self::Exhausted => "exhausted",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Minimum role required for `op`.
#[must_use]
pub const fn required(op: Op) -> Role {
    match op {
        Op::View => Role::Viewer,
        Op::Start
        | Op::Stop
        | Op::Freeze
        | Op::Thaw
        | Op::Exec
        | Op::Update
        | Op::Snapshot
        | Op::Fork(_)
        | Op::Dial
        | Op::Job => Role::Operator,
        Op::Restore
        | Op::Remove
        | Op::Export
        | Op::Attach
        | Op::Detach
        | Op::Configure
        | Op::CacheClear
        | Op::Prune
        | Op::Rules => Role::Owner,
    }
}

/// Returns whether `peer` is a host user (outside all sandbox UID ranges).
#[must_use]
pub fn is_host(policy: &AuthzPolicy, peer: &Peer) -> bool {
    peer.uid < policy.sandbox_uids
}

/// Returns whether `peer` is a host administrator.
#[must_use]
pub fn is_admin(policy: &AuthzPolicy, peer: &Peer) -> bool {
    is_host(policy, peer) && peer.groups.contains(&policy.admins)
}

/// Returns whether `peer` is allowed to create or fork a new sandbox.
#[must_use]
pub fn may_create(policy: &AuthzPolicy, peer: &Peer) -> bool {
    is_host(policy, peer)
        && (peer.groups.contains(&policy.users) || peer.groups.contains(&policy.admins))
}

/// Computes `peer`'s effective rank on `record` (`0` = no access, `1..=3` = Viewer..Owner).
#[must_use]
pub fn rank_of(policy: &AuthzPolicy, peer: &Peer, record: &Record) -> u8 {
    if !is_host(policy, peer) {
        return 0;
    }
    if peer.uid == record.owner || is_admin(policy, peer) {
        return 3;
    }
    if record
        .access
        .iter()
        .any(|grant| grant.applies(peer) && grant.share == Share::Operator)
    {
        return 2;
    }
    if record.access.iter().any(|grant| grant.applies(peer)) {
        return 1;
    }
    0
}

/// Returns whether `peer` holds sufficient role to perform `op` on `record`.
#[must_use]
pub fn may_operate(policy: &AuthzPolicy, peer: &Peer, record: &Record, op: Op) -> bool {
    rank_of(policy, peer, record) >= required(op).rank()
}

/// Registry mapping sandbox IDs to their records (including removed tombstones).
pub type Registry = BTreeMap<u64, Record>;

/// Dispatches a single authorization + lifecycle check against `registry`.
pub fn dispatch(
    policy: &AuthzPolicy,
    peer: &Peer,
    registry: &mut Registry,
    cmd: Command,
) -> Response {
    match cmd {
        Command::Create(id) => {
            if registry.contains_key(&id) {
                return Response::Conflict;
            }
            if !may_create(policy, peer) {
                return Response::Denied;
            }
            registry.insert(
                id,
                Record {
                    owner: peer.uid,
                    phase: Phase::Stopped,
                    access: Vec::new(),
                },
            );
            Response::Ok
        }
        Command::Operate(id, op) => {
            let Some(rec) = registry.get(&id).cloned() else {
                return Response::NotFound;
            };
            if !may_operate(policy, peer, &rec, op) {
                return Response::Denied;
            }
            let Some(next_phase) = next(rec.phase, op) else {
                return Response::Rejected;
            };

            match op {
                Op::Fork(child) => {
                    if !may_create(policy, peer) {
                        return Response::Denied;
                    }
                    if registry.contains_key(&child) {
                        return Response::Conflict;
                    }
                    registry.insert(
                        id,
                        Record {
                            phase: next_phase,
                            ..rec
                        },
                    );
                    registry.insert(
                        child,
                        Record {
                            owner: peer.uid,
                            phase: Phase::Stopped,
                            access: Vec::new(),
                        },
                    );
                    Response::Ok
                }
                _ => {
                    registry.insert(
                        id,
                        Record {
                            phase: next_phase,
                            ..rec
                        },
                    );
                    Response::Ok
                }
            }
        }
    }
}

/// Returns whether `peer` holds any role (viewer, operator, or owner) on `record`.
#[must_use]
pub fn can_view(policy: &AuthzPolicy, peer: &Peer, record: &Record) -> bool {
    rank_of(policy, peer, record) > 0
}

/// Replaces `id`'s grant list if `peer` is the owner or an administrator and
/// the sandbox has not been removed.
pub fn share(
    policy: &AuthzPolicy,
    peer: &Peer,
    registry: &mut Registry,
    id: u64,
    grants: Vec<Grant>,
) -> Response {
    let Some(rec) = registry.get(&id).cloned() else {
        return Response::NotFound;
    };
    if rank_of(policy, peer, &rec) == 3 {
        if rec.phase == Phase::Removed {
            return Response::Rejected;
        }
        registry.insert(
            id,
            Record {
                access: grants,
                ..rec
            },
        );
        Response::Ok
    } else {
        Response::Denied
    }
}

/// Combined daemon registry and slot table (`Sandbox.System.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemState {
    /// Sandboxes by numeric identifier.
    pub registry: Registry,
    /// Bounded slot table.
    pub slots: SlotTable,
}

impl SystemState {
    /// Creates an empty system state with `capacity` slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            registry: Registry::new(),
            slots: SlotTable::new(capacity),
        }
    }

    /// Executes one request atomically across authorization and slot allocation.
    pub fn step(&mut self, policy: &AuthzPolicy, peer: &Peer, cmd: Command) -> Response {
        let mut candidate_registry = self.registry.clone();
        let response = dispatch(policy, peer, &mut candidate_registry, cmd);
        if response != Response::Ok {
            return response;
        }

        if let Some(created_id) = cmd.creates() {
            let mut candidate_slots = self.slots.clone();
            if candidate_slots.allocate(created_id).is_none() {
                return Response::Exhausted;
            }
            self.registry = candidate_registry;
            self.slots = candidate_slots;
            return Response::Ok;
        }

        if let Some(removed_id) = cmd.removes() {
            self.slots.release(removed_id);
        }
        self.registry = candidate_registry;
        Response::Ok
    }
}

/// Combined daemon state and audit record counter (`Sandbox.Observe.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveState {
    /// Registry and slot table.
    pub sys: SystemState,
    /// Number of daemon-authored audit records emitted.
    pub audit_count: usize,
}

impl ObserveState {
    /// Creates an empty observed daemon state.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            sys: SystemState::new(capacity),
            audit_count: 0,
        }
    }

    /// Handles a request if the audit journal is available.
    pub fn step(
        &mut self,
        policy: &AuthzPolicy,
        audit_available: bool,
        peer: &Peer,
        cmd: Command,
    ) -> Response {
        if !audit_available {
            return Response::Unavailable;
        }
        let response = self.sys.step(policy, peer, cmd);
        self.audit_count += 1;
        response
    }

    /// Handles a grant update if the audit journal is available.
    pub fn grant(
        &mut self,
        policy: &AuthzPolicy,
        audit_available: bool,
        peer: &Peer,
        id: u64,
        grants: Vec<Grant>,
    ) -> Response {
        if !audit_available {
            return Response::Unavailable;
        }
        let response = share(policy, peer, &mut self.sys.registry, id, grants);
        self.audit_count += 1;
        response
    }
}
