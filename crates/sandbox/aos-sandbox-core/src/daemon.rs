//! Daemon request effect plans, startup recovery, admission, and quota pool (`Sandbox.Daemon`, `Sandbox.Limits`).
//!
//! Every request follows the same invariant shape:
//! 1. Acquire locks (host lock then sandbox lock).
//! 2. Run pure checks (`authorize`, `spec`, `policy`, `nameFree`, `references`, `admission`, `unattached`).
//! 3. Append the audit record before any mutation.
//! 4. Execute ordered mutations (or activation steps).
//! 5. Reply once, last.

use crate::activation::{ActivationStep, Part, START_STEPS, STOP_STEPS};
use crate::helpers::HelperCall;
use crate::host_policy::HostPolicy;
use crate::wire::Request;

/// Pre-mutation check performed by `aos-sandboxd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Role and lifecycle check (`Authz.dispatch` / `Authz.share`).
    Authorize,
    /// `Spec::problems` is empty.
    Spec,
    /// `HostPolicy::refusals` is empty for the owner.
    Policy,
    /// Per-user cap, capacity, disk pool, and ID limit.
    Admission,
    /// No other sandbox attaches the export(s) being deleted.
    Unattached,
    /// Referenced exporters and peer sandboxes exist and belong to the same owner.
    References,
    /// Sandbox name is unused among the owner's live sandboxes.
    NameFree,
}

impl Check {
    /// Canonical check label for `procedure` vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::Spec => "spec",
            Self::Policy => "policy",
            Self::Admission => "admission",
            Self::Unattached => "unattached",
            Self::References => "references",
            Self::NameFree => "nameFree",
        }
    }
}

/// Persistent file written atomically (write, fsync, rename, dir fsync).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileWrite {
    /// `/var/lib/aos-sandbox/next-id`
    NextId,
    /// `sandboxes/<ID>/meta.json`
    Record(u64),
    /// `sandboxes/<ID>/spec.json`
    Spec(u64),
    /// `sandboxes/<ID>/access.json`
    Access(u64),
}

/// Systemd unit group belonging to one sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitGroup {
    /// Main sandbox unit `aos-sandbox-<ID>.service`.
    Sandbox,
    /// Forwarded socket `.socket`/`.service` pairs.
    Sockets,
    /// Published port `.socket`/`.service` pairs.
    Publish,
}

impl UnitGroup {
    /// Canonical label for `procedure` vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Sockets => "sockets",
            Self::Publish => "publish",
        }
    }
}

/// Single ordered effect executed by `aos-sandboxd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Acquire host-wide exclusive lock.
    LockHost,
    /// Acquire sandbox exclusive lock.
    Lock(u64),
    /// Run a non-mutating check.
    Check(Check),
    /// Append one audit record to `aos-audit`.
    Audit,
    /// Atomically write a persistent metadata/spec/access file.
    Write(FileWrite),
    /// Invoke a stateless helper binary.
    Call(HelperCall),
    /// Read secrets as owner and stage under `/run/aos-sandbox/<ID>/secrets/`.
    Stage(u64),
    /// Remove staged secrets once the unit is active or stopped.
    Unstage(u64),
    /// Write `/run/aos-sandbox/<ID>/resolv.conf`.
    ResolvConf(u64),
    /// Start systemd unit group and wait for active.
    Start(UnitGroup, u64),
    /// Stop systemd unit group and wait for inactive.
    Stop(UnitGroup, u64),
    /// Freeze the sandbox cgroup.
    Freeze(u64),
    /// Thaw the sandbox cgroup (no-op if not frozen).
    Thaw(u64),
    /// Send reply frame and close connection.
    Reply,
}

impl Effect {
    /// Renders this effect in the exact text form of `Reference.Concrete.Procedure.effectText`.
    #[must_use]
    pub fn display_text(&self) -> String {
        match self {
            Self::LockHost => "lock host".to_string(),
            Self::Lock(id) => format!("lock {id}"),
            Self::Check(check) => format!("check {}", check.as_str()),
            Self::Audit => "audit".to_string(),
            Self::Write(FileWrite::NextId) => "write next-id".to_string(),
            Self::Write(FileWrite::Record(id)) => format!("write record {id}"),
            Self::Write(FileWrite::Spec(id)) => format!("write spec {id}"),
            Self::Write(FileWrite::Access(id)) => format!("write access {id}"),
            Self::Call(call) => format!("call {}", call.argv().join(" ")),
            Self::Stage(id) => format!("stage {id}"),
            Self::Unstage(id) => format!("unstage {id}"),
            Self::ResolvConf(id) => format!("resolv-conf {id}"),
            Self::Start(group, id) => format!("start {} {id}", group.as_str()),
            Self::Stop(group, id) => format!("stop {} {id}", group.as_str()),
            Self::Freeze(id) => format!("freeze {id}"),
            Self::Thaw(id) => format!("thaw {id}"),
            Self::Reply => "reply".to_string(),
        }
    }
}

/// Expands raising one activation [`Part`] into concrete daemon effects.
#[must_use]
pub fn raise(id: u64, part: Part) -> Vec<Effect> {
    match part {
        Part::Rootfs => vec![Effect::Call(HelperCall::RootfsUp(id))],
        Part::Net => vec![Effect::ResolvConf(id), Effect::Call(HelperCall::NetUp(id))],
        Part::Store => vec![Effect::Call(HelperCall::StoreSync(id))],
        Part::Binds => vec![Effect::Call(HelperCall::BindSync(id))],
        Part::Publish => vec![Effect::Start(UnitGroup::Publish, id)],
        Part::Unit => vec![
            Effect::Stage(id),
            Effect::Start(UnitGroup::Sockets, id),
            Effect::Start(UnitGroup::Sandbox, id),
            Effect::Unstage(id),
        ],
    }
}

/// Expands lowering one activation [`Part`] into concrete daemon effects.
#[must_use]
pub fn lower(id: u64, part: Part) -> Vec<Effect> {
    match part {
        Part::Unit => vec![
            Effect::Thaw(id),
            Effect::Stop(UnitGroup::Sandbox, id),
            Effect::Stop(UnitGroup::Sockets, id),
            Effect::Unstage(id),
        ],
        Part::Publish => vec![Effect::Stop(UnitGroup::Publish, id)],
        Part::Binds => vec![Effect::Call(HelperCall::BindDown(id))],
        Part::Store => vec![Effect::Call(HelperCall::StoreDown(id))],
        Part::Net => vec![Effect::Call(HelperCall::NetDown(id))],
        Part::Rootfs => vec![Effect::Call(HelperCall::RootfsDown(id))],
    }
}

/// Concrete effects for one [`ActivationStep`].
#[must_use]
pub fn step_effects(id: u64, step: ActivationStep) -> Vec<Effect> {
    match step {
        ActivationStep::Raise(part) => raise(id, part),
        ActivationStep::Lower(part) => lower(id, part),
    }
}

/// Full start effect sequence for sandbox `id`.
#[must_use]
pub fn start_effects(id: u64) -> Vec<Effect> {
    START_STEPS
        .into_iter()
        .flat_map(|step| step_effects(id, step))
        .collect()
}

/// Full stop / failed-start teardown effect sequence for sandbox `id`.
#[must_use]
pub fn stop_effects(id: u64) -> Vec<Effect> {
    STOP_STEPS
        .into_iter()
        .flat_map(|step| step_effects(id, step))
        .collect()
}

/// Runtime context supplied alongside a [`Request`] when computing its procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcedureContext {
    /// Whether the target sandbox currently has a live unit (`running` or `frozen`).
    pub active: bool,
    /// Fresh identifier allocated for a `create` or `fork`.
    pub fresh: u64,
}

/// Computes the ordered daemon [`Effect`] sequence for `request`.
#[must_use]
pub fn procedure(ctx: ProcedureContext, request: &Request) -> Vec<Effect> {
    let mut out = Vec::new();

    match request {
        Request::List | Request::Limits => {
            out.extend([
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Reply,
            ]);
        }
        Request::Create { seed, .. } => {
            out.extend([
                Effect::LockHost,
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Check(Check::Policy),
                Effect::Check(Check::NameFree),
                Effect::Check(Check::References),
                Effect::Check(Check::Admission),
                Effect::Audit,
                Effect::Write(FileWrite::NextId),
                Effect::Call(HelperCall::RootfsCreate(ctx.fresh)),
                Effect::Write(FileWrite::Record(ctx.fresh)),
                Effect::Write(FileWrite::Spec(ctx.fresh)),
                Effect::Write(FileWrite::Access(ctx.fresh)),
            ]);
            if *seed {
                out.push(Effect::Call(HelperCall::TreeSeed(ctx.fresh)));
            }
            out.push(Effect::Reply);
        }
        Request::Fork { id, .. } => {
            out.extend([
                Effect::LockHost,
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Policy),
                Effect::Check(Check::NameFree),
                Effect::Check(Check::Admission),
                Effect::Audit,
                Effect::Write(FileWrite::NextId),
                Effect::Call(HelperCall::RootfsFork {
                    parent: *id,
                    child: ctx.fresh,
                }),
                Effect::Write(FileWrite::Record(ctx.fresh)),
                Effect::Write(FileWrite::Spec(ctx.fresh)),
                Effect::Write(FileWrite::Access(ctx.fresh)),
                Effect::Reply,
            ]);
        }
        Request::Start { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Check(Check::Policy),
                Effect::Check(Check::References),
                Effect::Audit,
            ]);
            out.extend(start_effects(*id));
            out.push(Effect::Reply);
        }
        Request::Stop(id) | Request::Repair(id) => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
            ]);
            out.extend(stop_effects(*id));
            out.push(Effect::Reply);
        }
        Request::Freeze(id) => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Freeze(*id),
                Effect::Reply,
            ]);
        }
        Request::Thaw(id) => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Thaw(*id),
                Effect::Reply,
            ]);
        }
        Request::Remove(id) => {
            out.extend([
                Effect::LockHost,
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Unattached),
                Effect::Audit,
                Effect::Call(HelperCall::RootfsDestroy(*id)),
                Effect::Reply,
            ]);
        }
        Request::Status(_)
        | Request::Access(_)
        | Request::Stats(_)
        | Request::Wait(_)
        | Request::Snapshots(_)
        | Request::Exports(_)
        | Request::Sessions(_) => {
            out.extend([
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Reply,
            ]);
        }
        Request::Logs(id) | Request::Events(id) => {
            out.extend([
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::Logs(*id)),
                Effect::Reply,
            ]);
        }
        Request::Exec { id, .. } | Request::Job { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::ExecRun(*id)),
                Effect::Reply,
            ]);
        }
        Request::Dial { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::ExecDial(*id)),
                Effect::Reply,
            ]);
        }
        Request::Snapshot { id, name } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::RootfsSnapshot(*id, name.clone())),
                Effect::Reply,
            ]);
        }
        Request::SnapshotPublish { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Reply,
            ]);
        }
        Request::Restore { id, name } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::RootfsRestore(*id, name.clone())),
                Effect::Write(FileWrite::Spec(*id)),
                Effect::Reply,
            ]);
        }
        Request::SnapshotDelete { id, name } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::RootfsSnapshotDelete(*id, name.clone())),
                Effect::Reply,
            ]);
        }
        Request::Roots { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Audit,
                Effect::Write(FileWrite::Spec(*id)),
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::StoreSync(*id)));
            }
            out.push(Effect::Reply);
        }
        Request::Attach { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Check(Check::Policy),
                Effect::Check(Check::References),
                Effect::Audit,
                Effect::Write(FileWrite::Spec(*id)),
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::BindSync(*id)));
            }
            out.push(Effect::Reply);
        }
        Request::Detach { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Write(FileWrite::Spec(*id)),
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::BindSync(*id)));
            }
            out.push(Effect::Reply);
        }
        Request::Export { id, name, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::TreeExport(*id, name.clone())),
                Effect::Reply,
            ]);
        }
        Request::ExportDelete { id, name } => {
            out.extend([
                Effect::LockHost,
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Unattached),
                Effect::Audit,
                Effect::Call(HelperCall::TreeExportDelete(*id, name.clone())),
                Effect::Reply,
            ]);
        }
        Request::ExportView { id, name } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::TreeView(*id, name.clone())),
                Effect::Reply,
            ]);
        }
        Request::Configure { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Check(Check::Policy),
                Effect::Check(Check::References),
                Effect::Audit,
                Effect::Write(FileWrite::Spec(*id)),
                Effect::Reply,
            ]);
        }
        Request::Allow { id, .. } => {
            // Widening: persist spec first, then widen firewall.
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Check(Check::Spec),
                Effect::Check(Check::Policy),
                Effect::Check(Check::References),
                Effect::Audit,
                Effect::Write(FileWrite::Spec(*id)),
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::NetRules(*id)));
            }
            out.push(Effect::Reply);
        }
        Request::Deny { id, .. } => {
            // Narrowing: narrow firewall first, then persist spec.
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::NetRules(*id)));
            }
            out.extend([Effect::Write(FileWrite::Spec(*id)), Effect::Reply]);
        }
        Request::Share { id, .. } => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Write(FileWrite::Access(*id)),
                Effect::Reply,
            ]);
        }
        Request::CacheClear(id) => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
                Effect::Call(HelperCall::RootfsCacheClear(*id)),
                Effect::Reply,
            ]);
        }
        Request::ConfigSync(id) => {
            out.extend([
                Effect::Lock(*id),
                Effect::Check(Check::Authorize),
                Effect::Audit,
            ]);
            if ctx.active {
                out.push(Effect::Call(HelperCall::RootfsConfigSync(*id)));
            }
            out.push(Effect::Reply);
        }
    }

    out
}

/// Startup recovery procedure for one sandbox directory.
#[must_use]
pub fn recovery(id: u64, active: bool) -> Vec<Effect> {
    let mut out = vec![Effect::Lock(id)];
    if active {
        out.extend([
            Effect::Call(HelperCall::NetRules(id)),
            Effect::Call(HelperCall::StoreSync(id)),
            Effect::Call(HelperCall::BindSync(id)),
        ]);
    } else {
        out.extend(stop_effects(id));
    }
    out
}

/// Existing sandbox summary inspected under the host-wide lock for admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExistingSandbox {
    /// Sandbox owner UID.
    pub owner: u32,
    /// Sandbox disk quota in bytes.
    pub disk: u64,
}

/// Total disk quota committed across `existing`.
#[must_use]
pub fn committed_disk(existing: &[ExistingSandbox]) -> u64 {
    existing
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.disk))
}

/// Number of existing sandboxes owned by `owner`.
#[must_use]
pub fn owned_count(existing: &[ExistingSandbox], owner: u32) -> u64 {
    existing.iter().filter(|s| s.owner == owner).count() as u64
}

/// Decides whether a new sandbox for `owner` requesting `disk` bytes fits within `policy`.
#[must_use]
pub fn admit(policy: &HostPolicy, existing: &[ExistingSandbox], owner: u32, disk: u64) -> bool {
    let owned = owned_count(existing, owner);
    let count = existing.len() as u64;
    let Some(total_disk) = committed_disk(existing).checked_add(disk) else {
        return false;
    };
    let under_per_user =
        owned < policy.max_per_user || (policy.root_exempt_from_max_per_user && owner == 0);
    under_per_user && count < policy.capacity && total_disk <= policy.pool
}

/// Total disk quota committed in an abstract `(id, quota)` list (`Sandbox.Limits.total`).
#[must_use]
pub fn total_quota(quotas: &[(u64, u64)]) -> u64 {
    quotas
        .iter()
        .fold(0u64, |acc, (_, q)| acc.saturating_add(*q))
}

/// Admits `(id, quota)` into the shared disk pool if `total + quota <= capacity`.
#[must_use]
pub fn admit_quota(
    capacity: u64,
    quotas: &[(u64, u64)],
    id: u64,
    quota: u64,
) -> Option<Vec<(u64, u64)>> {
    let next_total = total_quota(quotas).checked_add(quota)?;
    if next_total <= capacity {
        let mut next = Vec::with_capacity(quotas.len() + 1);
        next.push((id, quota));
        next.extend_from_slice(quotas);
        Some(next)
    } else {
        None
    }
}

/// Removes `id` from the disk quota pool (`Sandbox.Limits.remove`).
#[must_use]
pub fn remove_quota(quotas: &[(u64, u64)], id: u64) -> Vec<(u64, u64)> {
    quotas
        .iter()
        .copied()
        .filter(|(other, _)| *other != id)
        .collect()
}
