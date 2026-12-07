import Sandbox.Wire
import Sandbox.Layout

/-!
# What the daemon reports

Nothing the daemon reports is stored for reporting. Status is computed at
each query; history is the journal.

## Phase

A sandbox's phase is not a field anywhere. The daemon derives it from two
observations (`phase`): whether the sandbox directory exists, and what
systemd says about `Layout.unit`. A sandbox whose identifier is below
`next-id` and has no directory is `removed`. The abstract model's `Phase`
is this function's result, so the model's transitions are claims about what
the daemon will observe next (`phase_active`).

## Status

The reply to `status` is a JSON object with the fields of `Status`, all read
at query time: the spec and record from the sandbox directory; `ActiveState`,
`FreezerState`, `InvocationID`, and the control group from systemd; memory,
CPU, and task counts from the unit's cgroup; disk use from the XFS project
quota. `residue` lists the parts that exist without a unit, which is empty
unless a crash interrupted a start or stop. `list` returns the first six
fields for each sandbox the caller can view.

## Journals

| Journal | Holds | Readable by |
| --- | --- | --- |
| namespace `aos-sandbox` | Each sandbox's console: PID 1's and its commands' output. | The daemon, which serves it through `aos-sbx-logs`. |
| namespace `aos-audit` | The daemon's audit records (`Audit`). Its socket is mode 0600. | Root. |
| the default journal | systemd's own records about each unit: started, stopped, exit status, out-of-memory kills. | As configured on the host. |

A payload has no journal socket: its console is a stream systemd labels with
the unit, so it can write message text and nothing else.

## Audit records

The daemon appends one record per request to `aos-audit` before it changes
anything (`Daemon.audit_before_change`). A reader accepts a record only if
the journal's own fields say root's `aos-sandboxd.service` wrote it
(`trustedMatch`); those fields begin with an underscore, the journal sets
them from the sender's credentials, and no field the daemon sends does
(`fields_untrusted_names`). For `exec` the record holds `argv[0]` only; for
a start it holds secret names, never values.
-/

namespace Sandbox.Report

open Text Lifecycle

/-! ## Phase -/

/-- What systemd reports about a sandbox's unit. -/
inductive UnitState where
  /-- No such unit, or it is inactive or failed. -/
  | absent
  /-- `ActiveState` is `active`, `activating`, or `deactivating`, and
  `FreezerState` is `running` or `thawing`. -/
  | running
  /-- Likewise active, and `FreezerState` is `frozen` or `freezing`. -/
  | frozen
  deriving Repr, DecidableEq

/-- A sandbox's phase, from whether its directory exists and its unit's
state. A unit without a directory is debris, removed at startup. -/
def phase (directory : Bool) (unit : UnitState) : Phase :=
  match directory, unit with
  | false, _ => .removed
  | true, .absent => .stopped
  | true, .running => .running
  | true, .frozen => .frozen

/-- A sandbox is active exactly when it has a directory and a live unit. -/
theorem phase_active (directory : Bool) (unit : UnitState) :
    active (phase directory unit) = (directory && unit != .absent) := by
  cases directory <;> cases unit <;> rfl

/-! ## Status -/

/-- A part of a running sandbox that can be left behind. -/
inductive Residue where
  | rootfs
  | net
  | store
  | binds
  | publish
  deriving Repr, DecidableEq

/-- The reply to `status`. Field names are the JSON names. -/
structure Status where
  id : Nat
  name : Text
  owner : Nat
  phase : Phase
  slot : Nat
  /-- Whether the sandbox's lock is held by a request in progress. -/
  busy : Bool
  /-- `Layout.unit`. -/
  unit : Text
  /-- The slot's first host user ID, XFS project ID, and address. -/
  uidFirst : Nat
  project : Nat
  address : Text
  /-- Bytes, from the cgroup; zero when stopped. -/
  memoryCurrent : Nat
  memoryPeak : Nat
  memoryMax : Nat
  /-- Microseconds of CPU time used, and throttled. -/
  cpuUsage : Nat
  cpuThrottled : Nat
  tasksCurrent : Nat
  tasksMax : Nat
  /-- Bytes, from the project quota. -/
  diskUsed : Nat
  diskQuota : Nat
  /-- Out-of-memory kills since the unit started. -/
  oomKills : Nat
  roots : List Text
  snapshots : List Text
  exports : List Text
  attachments : List Text
  /-- Parts that exist although there is no unit. -/
  residue : List Residue

/-- Whether a sandbox's disk is full: writes fail until something is
deleted. -/
def Status.diskFull (status : Status) : Bool :=
  decide (status.diskQuota ≤ status.diskUsed)

/-! ## Audit -/

/-- One audit record. -/
structure Audit where
  /-- The request's verb (`Wire.Request.verb`). -/
  verb : Text
  /-- The sandbox it names, if any. -/
  sandbox : Option Nat
  /-- The client, as the kernel reported it. -/
  peerUid : Nat
  peerPid : Nat
  /-- The decision made before any change (`Authz.Response`). -/
  result : Wire.Result
  /-- A new sandbox's identifier, for a create or fork. -/
  created : Option Nat
  /-- One word of detail: `argv[0]` of a command, a snapshot's name. -/
  detail : Option Text

/-- The message identifier of every audit record. -/
def messageId : Text := t!"5a0c0e9d2b7f4a51a3d68e1c7f209b44"

/-- The journal fields the daemon sends for a record. -/
def Audit.fields (audit : Audit) : List (Text × Text) :=
  [(t!"MESSAGE_ID", messageId),
   (t!"PRIORITY", t!"5"),
   (t!"MESSAGE", t!"aos-sandbox " ++ audit.verb ++ t!": " ++ audit.result.name),
   (t!"AOS_OP", audit.verb),
   (t!"AOS_RESULT", audit.result.name),
   (t!"AOS_PEER_UID", decimal audit.peerUid),
   (t!"AOS_PEER_PID", decimal audit.peerPid)] ++
  (match audit.sandbox with
   | some id => [(t!"AOS_SANDBOX", decimal id)]
   | none => []) ++
  (match audit.created with
   | some id => [(t!"AOS_CREATED", decimal id)]
   | none => []) ++
  (match audit.detail with
   | some detail => [(t!"AOS_DETAIL", detail)]
   | none => [])

/-- The journal matches a reader requires of an audit record. The journal
sets these fields itself from the sender's credentials. -/
def trustedMatch : List (Text × Text) :=
  [(t!"_SYSTEMD_UNIT", t!"aos-sandboxd.service"), (t!"_UID", t!"0")]

/-- No field the daemon sends is one of the journal's trusted fields: what
identifies a record as the daemon's is never something a sender supplies. -/
theorem fields_untrusted_names (audit : Audit) :
    ∀ field ∈ audit.fields, field.1.head? ≠ some '_' := by
  intro field mem
  simp only [Audit.fields, List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at mem
  rcases mem with ((first | second) | third) | fourth
  · rcases first with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp
  · cases sandbox : audit.sandbox <;> simp [sandbox] at second
    subst second
    simp
  · cases created : audit.created <;> simp [created] at third
    subst third
    simp
  · cases detail : audit.detail <;> simp [detail] at fourth
    subst fourth
    simp

/-- The journal match that selects one sandbox's console. Unit names are
never reused (`Layout.unit_injective`), so it selects one sandbox for ever. -/
def consoleMatch (id : Nat) : Text × Text :=
  (t!"_SYSTEMD_UNIT", Layout.unit id)

/-- A sandbox's disk is reported full iff its usage has reached or exceeded
its quota. -/
theorem Status.diskFull_iff (status : Status) :
    status.diskFull = true ↔ status.diskQuota ≤ status.diskUsed := by
  simp [Status.diskFull]

/-- Distinct sandboxes have distinct console journal matches. -/
theorem consoleMatch_injective {a b : Nat} (ha : a < Layout.maxId) (hb : b < Layout.maxId)
    (same : consoleMatch a = consoleMatch b) : a = b :=
  Layout.unit_injective ha hb (Prod.mk.inj same).2

/-- Every audit record carries the fixed `MESSAGE_ID`, operation verb, result
name, and kernel-reported peer UID and PID. -/
theorem Audit.fields_core (audit : Audit) :
    (t!"MESSAGE_ID", messageId) ∈ audit.fields ∧
      (t!"AOS_OP", audit.verb) ∈ audit.fields ∧
      (t!"AOS_RESULT", audit.result.name) ∈ audit.fields ∧
      (t!"AOS_PEER_UID", decimal audit.peerUid) ∈ audit.fields ∧
      (t!"AOS_PEER_PID", decimal audit.peerPid) ∈ audit.fields := by
  simp [Audit.fields]

/-- Every field in `trustedMatch` starts with `_` (journal-trusted, impossible
for an unprivileged sender to forge). -/
theorem trustedMatch_all_trusted :
    ∀ field ∈ trustedMatch, field.1.head? = some '_' := by decide

end Sandbox.Report
