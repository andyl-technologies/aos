import Sandbox.Lifecycle

/-!
# Request authorization

`aos-sandboxd` accepts requests on a Unix socket and identifies each client by
the credentials the kernel reports for the connection (`SO_PEERCRED`), never
by anything the client sends. The daemon serializes requests for a sandbox
with a lock, so each request is one atomic `dispatch` over the registry of
sandboxes.

The theorems state the authorization contract:

* a request that does not succeed changes nothing (`dispatch_unchanged`);
* a successful request was authorized: creation by a member of the users or
  admins group, any other operation by the sandbox's owner or an admin, and a
  fork by a client allowed to do both (`dispatch_authorized`);
* a request changes at most the sandbox it names and, for a fork, the child
  (`dispatch_frame`);
* a fork's child is a new sandbox owned by the client that asked for it
  (`fork_owner`);
* a sandbox's owner never changes (`owner_stable`), and a phase changes only
  along the lifecycle table (`phase_follows_lifecycle`); and
* a removed sandbox's identifier is never reused (`removed_permanent`).
-/

namespace Sandbox.Authz

open Lifecycle

/-- A client as the kernel reports it, with its user's groups. -/
structure Peer where
  /-- The client's user ID. -/
  uid : Nat
  /-- The groups of the client's user. -/
  groups : List Nat

/-- The daemon's configured groups. -/
structure Policy where
  /-- Members may create sandboxes. -/
  users : Nat
  /-- Members may operate on every sandbox. -/
  admins : Nat

/-- What the daemon records for one sandbox. -/
structure Record where
  /-- The user ID of the client that created the sandbox. -/
  owner : Nat
  /-- The sandbox's lifecycle phase. -/
  phase : Phase
  deriving DecidableEq

/-- The daemon's sandboxes by identifier. A removed sandbox keeps its record
as a tombstone. -/
abbrev Registry := Nat → Option Record

/-- A client request. -/
inductive Command where
  | create (id : Nat)
  | operate (id : Nat) (op : Op)

/-- The sandboxes a request may change: the one it names and, for a fork, the
child. -/
def Command.touches : Command → List Nat
  | .create id => [id]
  | .operate id (.fork child) => [id, child]
  | .operate id _ => [id]

/-- The daemon's answer to a request. -/
inductive Response where
  | ok
  | denied
  | notFound
  | conflict
  | rejected
  /-- The host has no free slot for a new sandbox. -/
  | exhausted
  deriving DecidableEq

/-- Whether the client is an administrator. -/
def isAdmin (pol : Policy) (peer : Peer) : Bool :=
  decide (pol.admins ∈ peer.groups)

/-- Whether the client may create sandboxes. -/
def mayCreate (pol : Policy) (peer : Peer) : Bool :=
  decide (pol.users ∈ peer.groups) || isAdmin pol peer

/-- Whether the client may operate on a sandbox. -/
def mayOperate (pol : Policy) (peer : Peer) (rec : Record) : Bool :=
  peer.uid == rec.owner || isAdmin pol peer

/-- The registry with one record replaced. -/
def Registry.set (reg : Registry) (id : Nat) (rec : Record) : Registry :=
  fun j => if j = id then some rec else reg j

/-- The registry after a successful operation, or the reason the operation
fails after the lifecycle table accepted it. A fork also records the child,
owned by the client that asked for it, under an identifier never used before. -/
def commit (pol : Policy) (peer : Peer) (reg : Registry) (id : Nat) (rec : Record) (ph : Phase) :
    Op → Registry × Response
  | .fork child =>
    if mayCreate pol peer then
      match reg child with
      | some _ => (reg, .conflict)
      | none => ((reg.set id { rec with phase := ph }).set child ⟨peer.uid, .stopped⟩, .ok)
    else (reg, .denied)
  | _ => (reg.set id { rec with phase := ph }, .ok)

/-- Handles one request. Authorization is decided before the lifecycle table
is consulted, so a client learns nothing about a sandbox it may not operate
on beyond its existence. -/
def dispatch (pol : Policy) (peer : Peer) (reg : Registry) : Command → Registry × Response
  | .create id =>
    match reg id with
    | some _ => (reg, .conflict)
    | none =>
      if mayCreate pol peer then (reg.set id ⟨peer.uid, .stopped⟩, .ok) else (reg, .denied)
  | .operate id op =>
    match reg id with
    | none => (reg, .notFound)
    | some rec =>
      if mayOperate pol peer rec then
        match next rec.phase op with
        | none => (reg, .rejected)
        | some ph => commit pol peer reg id rec ph op
      else (reg, .denied)

variable {pol : Policy} {peer : Peer} {reg : Registry}

/-- What a successful request did. Every other theorem follows from this
case analysis. -/
theorem dispatch_ok {cmd : Command} (h : (dispatch pol peer reg cmd).2 = .ok) :
    match cmd with
    | .create id =>
      reg id = none ∧ mayCreate pol peer = true ∧
        (dispatch pol peer reg cmd).1 = reg.set id ⟨peer.uid, .stopped⟩
    | .operate id op =>
      ∃ rec ph, reg id = some rec ∧ mayOperate pol peer rec = true ∧ next rec.phase op = some ph ∧
        match op with
        | .fork child =>
          mayCreate pol peer = true ∧ reg child = none ∧
            (dispatch pol peer reg cmd).1 =
              (reg.set id { rec with phase := ph }).set child ⟨peer.uid, .stopped⟩
        | _ => (dispatch pol peer reg cmd).1 = reg.set id { rec with phase := ph } := by
  cases cmd with
  | create id =>
    simp only [dispatch] at h ⊢
    split at h
    · simp at h
    · next free =>
      split at h
      · next allowed => simp [free, allowed]
      · simp at h
  | operate id op =>
    dsimp only
    cases found : reg id with
    | none => simp [dispatch, found] at h
    | some rec =>
      by_cases allowed : mayOperate pol peer rec = true
      · cases accepted : next rec.phase op with
        | none => simp [dispatch, found, allowed, accepted] at h
        | some ph =>
          have ran : dispatch pol peer reg (.operate id op) = commit pol peer reg id rec ph op := by
            simp [dispatch, found, allowed, accepted]
          rw [ran] at h ⊢
          refine ⟨rec, ph, rfl, allowed, accepted, ?_⟩
          cases op with
          | fork child =>
            simp only [commit] at h ⊢
            split at h
            · next creates =>
              split at h
              · simp at h
              · next free => simp [creates, free]
            · simp at h
          | _ => simp [commit]
      · simp [dispatch, found, allowed] at h

/-- A request that does not succeed changes nothing. -/
theorem dispatch_unchanged {cmd : Command} (h : (dispatch pol peer reg cmd).2 ≠ .ok) :
    (dispatch pol peer reg cmd).1 = reg := by
  cases cmd with
  | create id =>
    simp only [dispatch] at h ⊢
    repeat' split
    all_goals simp_all
  | operate id op =>
    cases found : reg id with
    | none => simp [dispatch, found]
    | some rec =>
      by_cases allowed : mayOperate pol peer rec = true
      · cases accepted : next rec.phase op with
        | none => simp [dispatch, found, allowed, accepted]
        | some ph =>
          have ran : dispatch pol peer reg (.operate id op) = commit pol peer reg id rec ph op := by
            simp [dispatch, found, allowed, accepted]
          rw [ran] at h ⊢
          cases op <;> simp only [commit] at h ⊢ <;> (repeat' split) <;> simp_all
      · simp [dispatch, found, allowed]

/-- A successful request was authorized: creation by a member of the users or
admins group, an operation by the sandbox's owner or an admin, and a fork by a
client allowed to do both. -/
theorem dispatch_authorized {cmd : Command} (h : (dispatch pol peer reg cmd).2 = .ok) :
    match cmd with
    | .create _ => mayCreate pol peer = true
    | .operate id op =>
      (∃ rec, reg id = some rec ∧ mayOperate pol peer rec = true) ∧
        ((∃ child, op = .fork child) → mayCreate pol peer = true) := by
  have ok := dispatch_ok h
  cases cmd with
  | create id => exact ok.2.1
  | operate id op =>
    obtain ⟨rec, ph, found, allowed, _, rest⟩ := ok
    refine ⟨⟨rec, found, allowed⟩, ?_⟩
    rintro ⟨child, rfl⟩
    exact rest.1

/-- A request changes no sandbox other than the ones it names. -/
theorem dispatch_frame {cmd : Command} {j : Nat} (hj : j ∉ cmd.touches) :
    (dispatch pol peer reg cmd).1 j = reg j := by
  by_cases h : (dispatch pol peer reg cmd).2 = .ok
  · have ok := dispatch_ok h
    cases cmd with
    | create id =>
      rw [ok.2.2]
      simp only [Command.touches, List.mem_singleton] at hj
      simp [Registry.set, hj]
    | operate id op =>
      obtain ⟨rec, ph, _, _, _, rest⟩ := ok
      cases op <;> simp only [Command.touches, List.mem_cons, List.not_mem_nil, or_false,
        not_or] at hj <;> simp only at rest
      case fork child => rw [rest.2.2]; simp [Registry.set, hj.1, hj.2]
      all_goals rw [rest]; simp [Registry.set, hj]
  · rw [dispatch_unchanged h]

/-- A sandbox's owner never changes, and its phase changes only along the
lifecycle table. -/
theorem record_step {cmd : Command} {id : Nat} {rec rec' : Record} (before : reg id = some rec)
    (after : (dispatch pol peer reg cmd).1 id = some rec') :
    rec'.owner = rec.owner ∧ (rec'.phase = rec.phase ∨ ∃ op, next rec.phase op = some rec'.phase) := by
  by_cases h : (dispatch pol peer reg cmd).2 = .ok
  · have ok := dispatch_ok h
    cases cmd with
    | create target =>
      have distinct : id ≠ target := fun eq => by simp [← eq, before] at ok
      rw [ok.2.2] at after
      simp only [Registry.set, distinct, ite_false] at after
      rw [before, Option.some.injEq] at after
      subst after
      exact ⟨rfl, .inl rfl⟩
    | operate target op =>
      obtain ⟨found, ph, hfound, _, accepted, rest⟩ := ok
      -- Every operation writes the target's new phase; a fork also writes a
      -- child that did not exist, so it cannot be `id`.
      have written : (dispatch pol peer reg (.operate target op)).1 id =
          if id = target then some { found with phase := ph } else reg id := by
        cases op <;> simp only at rest
        case fork child =>
          have fresh : id ≠ child := fun eq => by simp [← eq, before] at rest
          rw [rest.2.2]
          simp [Registry.set, fresh]
        all_goals rw [rest]; simp [Registry.set]
      rw [written] at after
      by_cases same : id = target
      · subst same
        rw [before, Option.some.injEq] at hfound
        subst hfound
        simp only [ite_true, Option.some.injEq] at after
        subst after
        exact ⟨rfl, .inr ⟨op, accepted⟩⟩
      · simp only [same, ite_false] at after
        rw [before, Option.some.injEq] at after
        subst after
        exact ⟨rfl, .inl rfl⟩
  · rw [dispatch_unchanged h, before, Option.some.injEq] at after
    subst after
    exact ⟨rfl, .inl rfl⟩

/-- A sandbox's owner never changes. -/
theorem owner_stable {cmd : Command} {id : Nat} {rec rec' : Record} (before : reg id = some rec)
    (after : (dispatch pol peer reg cmd).1 id = some rec') : rec'.owner = rec.owner :=
  (record_step before after).1

/-- A sandbox's phase changes only along the lifecycle table. -/
theorem phase_follows_lifecycle {cmd : Command} {id : Nat} {rec rec' : Record}
    (before : reg id = some rec) (after : (dispatch pol peer reg cmd).1 id = some rec') :
    rec'.phase = rec.phase ∨ ∃ op, next rec.phase op = some rec'.phase :=
  (record_step before after).2

/-- A record, once made, is never deleted. -/
theorem record_kept {cmd : Command} {id : Nat} {rec : Record} (before : reg id = some rec) :
    ∃ rec', (dispatch pol peer reg cmd).1 id = some rec' := by
  by_cases h : (dispatch pol peer reg cmd).2 = .ok
  · have ok := dispatch_ok h
    cases cmd with
    | create target =>
      rw [ok.2.2]
      simp only [Registry.set]
      split
      · exact ⟨_, rfl⟩
      · exact ⟨rec, before⟩
    | operate target op =>
      obtain ⟨found, ph, _, _, _, rest⟩ := ok
      cases op <;> simp only at rest
      case fork child =>
        rw [rest.2.2]
        simp only [Registry.set]
        repeat' split
        all_goals first | exact ⟨_, rfl⟩ | exact ⟨rec, before⟩
      all_goals
        rw [rest]
        simp only [Registry.set]
        split
        · exact ⟨_, rfl⟩
        · exact ⟨rec, before⟩
  · exact ⟨rec, by rw [dispatch_unchanged h, before]⟩

/-- A removed sandbox stays removed, so its identifier is never reused. -/
theorem removed_permanent {cmd : Command} {id : Nat} {rec : Record} (before : reg id = some rec)
    (removed : rec.phase = .removed) : (dispatch pol peer reg cmd).1 id = some rec := by
  obtain ⟨rec', after⟩ := record_kept (cmd := cmd) before
  obtain ⟨owner, phase⟩ := record_step before after
  have phase' : rec'.phase = rec.phase := by
    rcases phase with same | ⟨op, moved⟩
    · exact same
    · rw [removed, removed_final] at moved
      simp at moved
  rw [after]
  cases rec
  cases rec'
  simp_all

/-- Creating a sandbox records the client as its owner. -/
theorem create_owner {id : Nat} (h : (dispatch pol peer reg (.create id)).2 = .ok) :
    (dispatch pol peer reg (.create id)).1 id = some ⟨peer.uid, .stopped⟩ := by
  rw [(dispatch_ok h).2.2]
  simp [Registry.set]

/-- A fork's child is a new, stopped sandbox owned by the client that asked
for it, whoever owns the parent. -/
theorem fork_owner {id child : Nat} (h : (dispatch pol peer reg (.operate id (.fork child))).2 = .ok) :
    reg child = none ∧
      (dispatch pol peer reg (.operate id (.fork child))).1 child = some ⟨peer.uid, .stopped⟩ := by
  obtain ⟨_, _, _, _, _, _, free, result⟩ := dispatch_ok h
  rw [result]
  exact ⟨free, by simp [Registry.set]⟩

end Sandbox.Authz
