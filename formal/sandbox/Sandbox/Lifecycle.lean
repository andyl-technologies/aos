/-!
# Sandbox lifecycle

A sandbox is a directory of state plus, while it runs, a systemd unit. Its
phase is the unit's state: `running` and `frozen` are an active unit (frozen
through the cgroup freezer), `stopped` is no unit, and `removed` is a
tombstone that keeps the identifier from being reused.

`next` is the complete transition table; an operation it does not list is
rejected. The theorems state the rules the table must keep:

* the writable layer is copied, for a snapshot or a fork, only while no
  process can write it (`copy_quiescent`), and replaced, for a restore, only
  while no process exists (`restore_stopped`);
* a store update is accepted in every phase but `removed` and never changes
  the phase (`update_any_phase`);
* commands run only in a running sandbox (`exec_running`);
* only a stopped sandbox is removed, and removal is final
  (`remove_stopped`, `removed_final`); and
* the spec's limits and base image change only while stopped
  (`configure_stopped`), while its network rules, attachments, snapshots, and
  exports change in any phase;
* after a host reboot, or after the payload exits on its own, no sandbox is
  active (`boot_inactive`, `exit_inactive`).
-/

namespace Sandbox.Lifecycle

/-- The phase of one sandbox. -/
inductive Phase where
  | stopped
  | running
  | frozen
  | removed
  deriving Repr, DecidableEq

/-- An operation the daemon performs on one sandbox. -/
inductive Op where
  | start
  | stop
  | freeze
  | thaw
  | exec
  | snapshot
  /-- Copies the sandbox into a new sandbox with the identifier `child`. -/
  | fork (child : Nat)
  /-- Replaces the writable layer and roots with a snapshot's. -/
  | restore
  /-- Changes the sandbox's store roots. -/
  | update
  /-- Reads status, logs, or events. -/
  | view
  /-- Adds or replaces a host directory or export under `/mnt`. -/
  | attach
  /-- Removes an attachment. -/
  | detach
  /-- Publishes an immutable copy of a workspace subtree. -/
  | export
  /-- Changes the spec: limits, base image, network rules, secrets, grants. -/
  | configure
  /-- Empties the sandbox's private cache layers. -/
  | cacheClear
  /-- Connects a forwarded port to the sandbox's loopback. -/
  | dial
  /-- Queries, signals, or reads the output of a detached command. -/
  | job
  /-- Deletes a snapshot or an export. -/
  | prune
  /-- Changes the network rules of the spec and of the running filter. -/
  | rules
  | remove
  deriving Repr, DecidableEq

/-- The phase after an operation, or `none` when the daemon rejects it. A
snapshot, fork, or export leaves the sandbox in its phase; the fork's child
starts `stopped`. To stop a frozen sandbox the daemon thaws the unit and then
stops it, as one request. A restore needs a stopped sandbox, not merely a frozen
one: frozen processes still hold open files and mapped pages of the layer a
restore would replace. -/
def next : Phase → Op → Option Phase
  | .stopped, .start => some .running
  | .running, .stop => some .stopped
  | .frozen, .stop => some .stopped
  | .running, .freeze => some .frozen
  | .frozen, .thaw => some .running
  | .running, .exec => some .running
  | .stopped, .snapshot => some .stopped
  | .frozen, .snapshot => some .frozen
  | .stopped, .fork _ => some .stopped
  | .frozen, .fork _ => some .frozen
  | .stopped, .restore => some .stopped
  | .stopped, .update => some .stopped
  | .running, .update => some .running
  | .frozen, .update => some .frozen
  | .stopped, .view => some .stopped
  | .running, .view => some .running
  | .frozen, .view => some .frozen
  | .stopped, .attach => some .stopped
  | .running, .attach => some .running
  | .frozen, .attach => some .frozen
  | .stopped, .detach => some .stopped
  | .running, .detach => some .running
  | .frozen, .detach => some .frozen
  | .stopped, .export => some .stopped
  | .frozen, .export => some .frozen
  | .stopped, .configure => some .stopped
  | .stopped, .cacheClear => some .stopped
  | .stopped, .prune => some .stopped
  | .running, .prune => some .running
  | .frozen, .prune => some .frozen
  | .stopped, .rules => some .stopped
  | .running, .rules => some .running
  | .frozen, .rules => some .frozen
  | .running, .dial => some .running
  | .running, .job => some .running
  | .stopped, .remove => some .removed
  | _, _ => none

/-- Whether a process in the sandbox can write its writable layer. -/
def writable : Phase → Bool
  | .running => true
  | _ => false

/-- Whether an operation copies the writable layer. -/
def Op.copies : Op → Bool
  | .snapshot => true
  | .fork _ => true
  | .export => true
  | _ => false

/-- Whether an operation replaces the writable layer. -/
def Op.replaces : Op → Bool
  | .restore => true
  | _ => false

/-- Whether a sandbox has a systemd unit. -/
def active : Phase → Bool
  | .running => true
  | .frozen => true
  | _ => false

/-- The phase after the sandbox's processes end on their own: PID 1 exits or
the kernel kills the unit for exceeding its memory limit. No request causes
this, and the unit is gone afterwards. -/
def exit : Phase → Phase
  | .running => .stopped
  | .frozen => .stopped
  | ph => ph

/-- The phase after a host reboot: no transient unit survives one. -/
def boot : Phase → Phase
  | .running => .stopped
  | .frozen => .stopped
  | ph => ph

/-- The writable layer is copied only while nothing can write it, and the
copy does not change the sandbox's phase. -/
theorem copy_quiescent {ph ph' : Phase} {op : Op} (copies : op.copies = true)
    (h : next ph op = some ph') : writable ph = false ∧ ph' = ph := by
  cases ph <;> cases op <;> simp_all [next, Op.copies, writable]

/-- The writable layer is replaced only while the sandbox has no process. -/
theorem restore_stopped {ph ph' : Phase} {op : Op} (replaces : op.replaces = true)
    (h : next ph op = some ph') : ph = .stopped ∧ ph' = .stopped := by
  cases ph <;> cases op <;> simp_all [next, Op.replaces]

/-- A store update is accepted in every phase but `removed` and keeps the
phase. -/
theorem update_any_phase (ph : Phase) :
    next ph .update = if ph = .removed then none else some ph := by
  cases ph <;> rfl

/-- A view never changes the phase. -/
theorem view_keeps {ph ph' : Phase} (h : next ph .view = some ph') : ph' = ph := by
  cases ph <;> simp_all [next]

/-- The spec's limits and base image change, and caches are emptied, only
while the sandbox is stopped. -/
theorem configure_stopped {ph ph' : Phase} {op : Op} (h : next ph op = some ph')
    (is : op = .configure ∨ op = .cacheClear) : ph = .stopped ∧ ph' = .stopped := by
  rcases is with rfl | rfl <;> cases ph <;> simp_all [next]

/-- A port forward and a job query reach only a running sandbox. -/
theorem dial_running {ph ph' : Phase} {op : Op} (h : next ph op = some ph')
    (is : op = .dial ∨ op = .job) : ph = .running ∧ ph' = .running := by
  rcases is with rfl | rfl <;> cases ph <;> simp_all [next]

/-- After the payload exits no unit exists. -/
theorem exit_inactive (ph : Phase) : active (exit ph) = false := by
  cases ph <;> rfl

/-- Commands run only in a running sandbox. -/
theorem exec_running {ph ph' : Phase} (h : next ph .exec = some ph') : ph = .running := by
  cases ph <;> simp_all [next]

/-- Only a stopped sandbox is removed. -/
theorem remove_stopped {ph ph' : Phase} (h : next ph .remove = some ph') :
    ph = .stopped ∧ ph' = .removed := by
  cases ph <;> simp_all [next]

/-- A removed sandbox accepts no operation. -/
theorem removed_final (op : Op) : next .removed op = none := by
  cases op <;> rfl

/-- No operation other than removal produces a removed sandbox. -/
theorem removed_only_by_remove {ph : Phase} {op : Op} (h : next ph op = some .removed) :
    op = .remove := by
  cases ph <;> cases op <;> simp_all [next]

/-- Thawing undoes freezing. -/
theorem thaw_freeze {ph ph' : Phase} (h : next ph .freeze = some ph') :
    next ph' .thaw = some ph := by
  cases ph <;> simp only [next, Option.some.injEq, reduceCtorEq] at h <;> subst h <;> rfl

/-- After a reboot no sandbox has a unit, and a second reboot changes nothing. -/
theorem boot_inactive (ph : Phase) : active (boot ph) = false ∧ boot (boot ph) = boot ph := by
  cases ph <;> simp [boot, active]

end Sandbox.Lifecycle
