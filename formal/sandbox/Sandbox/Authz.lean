import Sandbox.Lifecycle
import Sandbox.Relation

/-!
# Request authorization

`aos-sandboxd` accepts requests on a Unix socket and identifies each client by
the user ID the kernel reports for the connection (`SO_PEERCRED`), never by
anything the client sends, and looks the user's groups up at each request.
The daemon serializes requests for a sandbox with a lock, so each request is
one atomic `dispatch` over the registry of sandboxes.

A sandbox has exactly one owner, the user who created it, and the owner never
changes. The owner may grant other host users and groups one of two lesser
roles. Roles are ordered, and each operation needs a minimum role
(`required`):

* a *viewer* reads status, logs, and events;
* an *operator* also starts, stops, freezes, runs commands, updates store
  roots, snapshots, and forks; and
* the *owner*, or an admin, also restores, removes, exports, changes
  attachments and the rest of the spec, and edits the grants.

Whoever may run a command in a sandbox is root inside it and so reads its
whole writable layer and every secret delivered to it. Operator is therefore
a grant of the owner's data and of the owner's access to the sandbox's host
directories; viewer is the only role that keeps them private.

The theorems state the authorization contract:

* a request that does not succeed changes nothing (`dispatch_unchanged`);
* a successful request was made by a client whose role allows the operation,
  and a fork also needs the right to create (`dispatch_authorized`);
* a client below operator changes nothing (`viewer_inert`), and a grant never
  reaches owner (`grant_below_owner`);
* a process running in any sandbox is never authorized, and never becomes an
  owner (`sandbox_peer_refused`, `owner_host`);
* a request changes at most the sandbox it names and, for a fork, the child
  (`dispatch_frame`);
* a sandbox's owner and grants are untouched by every operation, and its
  phase changes only along the lifecycle table (`record_step`); only the
  owner or an admin changes the grants (`share_owner`);
* a fork's child is a new sandbox owned by the client that asked for it, with
  no grants (`fork_owner`); and
* a removed sandbox's identifier is never reused (`removed_permanent`).
-/

namespace Sandbox.Authz

open Lifecycle

/-- A client: the user ID the kernel reports and that user's groups. -/
structure Peer where
  /-- The client's user ID. -/
  uid : Nat
  /-- The groups of the client's user. -/
  groups : List Nat

/-- The daemon's configuration. -/
structure Policy where
  /-- Members of this group may create sandboxes. -/
  users : Nat
  /-- Members of this group hold the owner's role on every sandbox. -/
  admins : Nat
  /-- The first user ID of the range sandboxes' user namespaces map to. Host
  users are below it; every process inside a sandbox is at or above it. -/
  sandboxUids : Nat

/-- A role an owner can grant. -/
inductive Share where
  | viewer
  | operator
  deriving Repr, DecidableEq

/-- What a client may do to one sandbox. -/
inductive Role where
  | viewer
  | operator
  | owner
  deriving Repr, DecidableEq

/-- Roles in order. No role is rank 0. -/
def Role.rank : Role → Nat
  | .viewer => 1
  | .operator => 2
  | .owner => 3

/-- Who a grant names. -/
inductive Subject where
  | user (uid : Nat)
  | group (gid : Nat)
  deriving Repr, DecidableEq

/-- One entry of a sandbox's grant list. -/
structure Grant where
  subject : Subject
  share : Share
  deriving Repr, DecidableEq

/-- What the daemon records for one sandbox. -/
structure Record where
  /-- The user ID of the client that created the sandbox. -/
  owner : Nat
  /-- The sandbox's lifecycle phase. -/
  phase : Phase
  /-- The roles the owner has granted. -/
  access : List Grant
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
  /-- The audit journal cannot be written, so nothing may change. -/
  | unavailable
  deriving DecidableEq

/-- The least role each operation needs. -/
def required : Op → Role
  | .view => .viewer
  | .start | .stop | .freeze | .thaw | .exec | .update | .snapshot | .fork _ | .dial | .job =>
    .operator
  | .restore | .remove | .export | .attach | .detach | .configure | .cacheClear | .prune
  | .rules => .owner

/-- Whether the client is a host user rather than a process in a sandbox. -/
def isHost (pol : Policy) (peer : Peer) : Bool :=
  decide (peer.uid < pol.sandboxUids)

/-- Whether the client is an administrator. -/
def isAdmin (pol : Policy) (peer : Peer) : Bool :=
  isHost pol peer && decide (pol.admins ∈ peer.groups)

/-- Whether the client may create sandboxes. -/
def mayCreate (pol : Policy) (peer : Peer) : Bool :=
  isHost pol peer && (decide (pol.users ∈ peer.groups) || decide (pol.admins ∈ peer.groups))

/-- Whether a grant names the client. -/
def Grant.applies (peer : Peer) (grant : Grant) : Bool :=
  match grant.subject with
  | .user uid => uid == peer.uid
  | .group gid => decide (gid ∈ peer.groups)

/-- The rank of the client's role on a sandbox, or 0 when it has none. Grants
only add: there are no deny entries. -/
def rankOf (pol : Policy) (peer : Peer) (rec : Record) : Nat :=
  if isHost pol peer then
    if peer.uid == rec.owner || isAdmin pol peer then 3
    else if rec.access.any fun grant => grant.applies peer && grant.share == .operator then 2
    else if rec.access.any fun grant => grant.applies peer then 1
    else 0
  else 0

/-- Whether the client's role allows an operation. -/
def mayOperate (pol : Policy) (peer : Peer) (rec : Record) (op : Op) : Bool :=
  decide ((required op).rank ≤ rankOf pol peer rec)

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
      | none => ((reg.set id { rec with phase := ph }).set child ⟨peer.uid, .stopped, []⟩, .ok)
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
      if mayCreate pol peer then (reg.set id ⟨peer.uid, .stopped, []⟩, .ok) else (reg, .denied)
  | .operate id op =>
    match reg id with
    | none => (reg, .notFound)
    | some rec =>
      if mayOperate pol peer rec op then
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
        (dispatch pol peer reg cmd).1 = reg.set id ⟨peer.uid, .stopped, []⟩
    | .operate id op =>
      ∃ rec ph, reg id = some rec ∧ mayOperate pol peer rec op = true ∧ next rec.phase op = some ph ∧
        match op with
        | .fork child =>
          mayCreate pol peer = true ∧ reg child = none ∧
            (dispatch pol peer reg cmd).1 =
              (reg.set id { rec with phase := ph }).set child ⟨peer.uid, .stopped, []⟩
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
      by_cases allowed : mayOperate pol peer rec op = true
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
      by_cases allowed : mayOperate pol peer rec op = true
      · cases accepted : next rec.phase op with
        | none => simp [dispatch, found, allowed, accepted]
        | some ph =>
          have ran : dispatch pol peer reg (.operate id op) = commit pol peer reg id rec ph op := by
            simp [dispatch, found, allowed, accepted]
          rw [ran] at h ⊢
          cases op <;> simp only [commit] at h ⊢ <;> (repeat' split) <;> simp_all
      · simp [dispatch, found, allowed]

/-- A successful request was authorized: creation by a host user in the users
or admins group, an operation by a client whose role allows it, and a fork by
a client allowed to do both. -/
theorem dispatch_authorized {cmd : Command} (h : (dispatch pol peer reg cmd).2 = .ok) :
    match cmd with
    | .create _ => mayCreate pol peer = true
    | .operate id op =>
      (∃ rec, reg id = some rec ∧ (required op).rank ≤ rankOf pol peer rec) ∧
        ((∃ child, op = .fork child) → mayCreate pol peer = true) := by
  have ok := dispatch_ok h
  cases cmd with
  | create id => exact ok.2.1
  | operate id op =>
    obtain ⟨rec, ph, found, allowed, _, rest⟩ := ok
    refine ⟨⟨rec, found, by simpa [mayOperate] using allowed⟩, ?_⟩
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
      cases op with
      | fork child =>
        simp only [Command.touches, List.mem_cons, List.not_mem_nil, or_false, not_or] at hj
        simp only at rest
        rw [rest.2.2]
        simp [Registry.set, hj.1, hj.2]
      | _ =>
        simp only [Command.touches, List.mem_cons, List.not_mem_nil, or_false] at hj
        simp only at rest
        rw [rest]
        simp [Registry.set, hj]
  · rw [dispatch_unchanged h]

/-- No operation changes a sandbox's owner or grants, and its phase changes
only along the lifecycle table. -/
theorem record_step {cmd : Command} {id : Nat} {rec rec' : Record} (before : reg id = some rec)
    (after : (dispatch pol peer reg cmd).1 id = some rec') :
    rec'.owner = rec.owner ∧ rec'.access = rec.access ∧
      (rec'.phase = rec.phase ∨ ∃ op, next rec.phase op = some rec'.phase) := by
  by_cases h : (dispatch pol peer reg cmd).2 = .ok
  · have ok := dispatch_ok h
    cases cmd with
    | create target =>
      have distinct : id ≠ target := fun eq => by simp [← eq, before] at ok
      rw [ok.2.2] at after
      simp only [Registry.set, distinct, ite_false] at after
      rw [before, Option.some.injEq] at after
      subst after
      exact ⟨rfl, rfl, .inl rfl⟩
    | operate target op =>
      obtain ⟨found, ph, hfound, _, accepted, rest⟩ := ok
      -- Every operation writes the target's new phase; a fork also writes a
      -- child that did not exist, so it cannot be `id`.
      have written : (dispatch pol peer reg (.operate target op)).1 id =
          if id = target then some { found with phase := ph } else reg id := by
        cases op with
        | fork child =>
          simp only at rest
          have fresh : id ≠ child := fun eq => by simp [← eq, before] at rest
          rw [rest.2.2]
          simp [Registry.set, fresh]
        | _ =>
          simp only at rest
          rw [rest]
          simp [Registry.set]
      rw [written] at after
      by_cases same : id = target
      · subst same
        rw [before, Option.some.injEq] at hfound
        subst hfound
        simp only [ite_true, Option.some.injEq] at after
        subst after
        exact ⟨rfl, rfl, .inr ⟨op, accepted⟩⟩
      · simp only [same, ite_false] at after
        rw [before, Option.some.injEq] at after
        subst after
        exact ⟨rfl, rfl, .inl rfl⟩
  · rw [dispatch_unchanged h, before, Option.some.injEq] at after
    subst after
    exact ⟨rfl, rfl, .inl rfl⟩

/-- A sandbox's owner never changes. -/
theorem owner_stable {cmd : Command} {id : Nat} {rec rec' : Record} (before : reg id = some rec)
    (after : (dispatch pol peer reg cmd).1 id = some rec') : rec'.owner = rec.owner :=
  (record_step before after).1

/-- A sandbox's phase changes only along the lifecycle table. -/
theorem phase_follows_lifecycle {cmd : Command} {id : Nat} {rec rec' : Record}
    (before : reg id = some rec) (after : (dispatch pol peer reg cmd).1 id = some rec') :
    rec'.phase = rec.phase ∨ ∃ op, next rec.phase op = some rec'.phase :=
  (record_step before after).2.2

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
      cases op with
      | fork child =>
        simp only at rest
        rw [rest.2.2]
        simp only [Registry.set]
        repeat' split
        all_goals first | exact ⟨_, rfl⟩ | exact ⟨rec, before⟩
      | _ =>
        simp only at rest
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
  obtain ⟨owner, access, phase⟩ := record_step before after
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
    (dispatch pol peer reg (.create id)).1 id = some ⟨peer.uid, .stopped, []⟩ := by
  rw [(dispatch_ok h).2.2]
  simp [Registry.set]

/-- A fork's child is a new, stopped sandbox owned by the client that asked
for it, whoever owns the parent, and nobody else holds a role on it. -/
theorem fork_owner {id child : Nat} (h : (dispatch pol peer reg (.operate id (.fork child))).2 = .ok) :
    reg child = none ∧
      (dispatch pol peer reg (.operate id (.fork child))).1 child =
        some ⟨peer.uid, .stopped, []⟩ := by
  obtain ⟨_, _, _, _, _, _, free, result⟩ := dispatch_ok h
  rw [result]
  exact ⟨free, by simp [Registry.set]⟩

/-! ## Roles -/

/-- A client that may create sandboxes is a host user. -/
theorem mayCreate_host (h : mayCreate pol peer = true) : peer.uid < pol.sandboxUids := by
  simp only [mayCreate, isHost, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1

/-- Only the owner or an admin holds the owner's rank. -/
theorem rank_owner {rec : Record} (h : rankOf pol peer rec = 3) :
    peer.uid = rec.owner ∨ isAdmin pol peer = true := by
  unfold rankOf at h
  repeat' split at h
  all_goals simp_all

/-- No grant list gives a client the owner's rank. -/
theorem grant_below_owner {rec : Record} (other : peer.uid ≠ rec.owner)
    (plain : isAdmin pol peer = false) : rankOf pol peer rec ≤ 2 := by
  unfold rankOf
  repeat' split
  all_goals simp_all

/-- A process inside a sandbox holds no role on any sandbox. -/
theorem rank_sandbox {rec : Record} (inside : pol.sandboxUids ≤ peer.uid) :
    rankOf pol peer rec = 0 := by
  simp [rankOf, isHost, Nat.not_lt.mpr inside]

/-- Every operation needs some role. -/
theorem required_pos (op : Op) : 0 < (required op).rank := by
  cases op <;> simp [required, Role.rank]

/-- No request from a process inside a sandbox succeeds, even if the daemon's
socket is bound into it. -/
theorem sandbox_peer_refused {cmd : Command} (inside : pol.sandboxUids ≤ peer.uid) :
    (dispatch pol peer reg cmd).2 ≠ .ok := by
  intro ok
  have authorized := dispatch_authorized ok
  cases cmd with
  | create id => exact absurd (mayCreate_host authorized) (Nat.not_lt.mpr inside)
  | operate id op =>
    obtain ⟨⟨rec, _, allowed⟩, _⟩ := authorized
    rw [rank_sandbox inside] at allowed
    exact absurd (required_pos op) (Nat.not_lt.mpr allowed)

/-- A client below operator changes no sandbox. -/
theorem viewer_inert {id : Nat} {op : Op} {rec : Record} (found : reg id = some rec)
    (low : rankOf pol peer rec < 2) (j : Nat) :
    (dispatch pol peer reg (.operate id op)).1 j = reg j := by
  by_cases h : (dispatch pol peer reg (.operate id op)).2 = .ok
  · obtain ⟨rec', ph, found', allowed, accepted, written⟩ := dispatch_ok h
    rw [found, Option.some.injEq] at found'
    subst found'
    have enough : (required op).rank ≤ rankOf pol peer rec := by simpa [mayOperate] using allowed
    have isView : op = .view := by
      cases op <;> first | rfl | (simp [required, Role.rank] at enough; omega)
    subst isView
    simp only at written
    rw [written, view_keeps accepted]
    by_cases same : j = id
    · simp [Registry.set, same, found]
    · simp [Registry.set, same]
  · rw [dispatch_unchanged h]

/-- Every owner is a host user: no process inside a sandbox ever owns one, so
the daemon never opens a host path with a sandbox's credentials. -/
theorem owner_host {cmd : Command} {id : Nat} {rec' : Record}
    (inv : ∀ id rec, reg id = some rec → rec.owner < pol.sandboxUids)
    (after : (dispatch pol peer reg cmd).1 id = some rec') : rec'.owner < pol.sandboxUids := by
  cases existed : reg id with
  | some rec => exact (record_step existed after).1 ▸ inv id rec existed
  | none =>
    by_cases h : (dispatch pol peer reg cmd).2 = .ok
    · have ok := dispatch_ok h
      cases cmd with
      | create target =>
        rw [ok.2.2] at after
        by_cases same : id = target
        · simp only [Registry.set, same, ite_true, Option.some.injEq] at after
          subst after
          exact mayCreate_host ok.2.1
        · simp [Registry.set, same, existed] at after
      | operate target op =>
        obtain ⟨found, ph, hfound, _, _, rest⟩ := ok
        have distinct : id ≠ target := fun eq => by simp [eq, hfound] at existed
        cases op with
        | fork child =>
          simp only at rest
          rw [rest.2.2] at after
          by_cases isChild : id = child
          · simp only [Registry.set, isChild, ite_true, Option.some.injEq] at after
            subst after
            exact mayCreate_host rest.1
          · simp [Registry.set, isChild, distinct, existed] at after
        | _ =>
          simp only at rest
          rw [rest] at after
          simp [Registry.set, distinct, existed] at after
    · rw [dispatch_unchanged h, existed] at after
      simp at after

/-! ## Grants -/

/-- Replaces a sandbox's grant list. Only the owner or an admin may, and a
removed sandbox cannot be modified. Authorization is checked before phase so an
unauthorized caller learns nothing about the lifecycle state. -/
def share (pol : Policy) (peer : Peer) (reg : Registry) (id : Nat) (grants : List Grant) :
    Registry × Response :=
  match reg id with
  | none => (reg, .notFound)
  | some rec =>
    if rankOf pol peer rec = 3 then
      if rec.phase = .removed then (reg, .rejected)
      else (reg.set id { rec with access := grants }, .ok)
    else (reg, .denied)

/-- A successful change to the grants was made by the owner or an admin on a
non-removed sandbox, and changed nothing but that sandbox's grants. -/
theorem share_owner {id : Nat} {grants : List Grant}
    (h : (share pol peer reg id grants).2 = .ok) :
    ∃ rec, reg id = some rec ∧ rec.phase ≠ .removed ∧
      (peer.uid = rec.owner ∨ isAdmin pol peer = true) ∧
      (share pol peer reg id grants).1 = reg.set id { rec with access := grants } := by
  cases found : reg id with
  | none => simp [share, found] at h
  | some rec =>
    by_cases ranked : rankOf pol peer rec = 3
    · by_cases rem : rec.phase = .removed
      · simp [share, found, ranked, rem] at h
      · exact ⟨rec, rfl, rem, rank_owner ranked, by simp [share, found, ranked, rem]⟩
    · simp [share, found, ranked] at h

/-- A failed `share` changes nothing. -/
theorem share_unchanged {id : Nat} {grants : List Grant}
    (h : (share pol peer reg id grants).2 ≠ .ok) :
    (share pol peer reg id grants).1 = reg := by
  unfold share at h ⊢
  repeat' split
  all_goals simp_all

/-- A `share` changes no sandbox other than the one it names. -/
theorem share_frame {id j : Nat} {grants : List Grant} (other : j ≠ id) :
    (share pol peer reg id grants).1 j = reg j := by
  by_cases h : (share pol peer reg id grants).2 = .ok
  · obtain ⟨_, _, _, _, written⟩ := share_owner h
    rw [written]
    simp [Registry.set, other]
  · rw [share_unchanged h]

/-- No `share` modifies a removed sandbox tombstone. -/
theorem share_removed_permanent {id target : Nat} {grants : List Grant} {rec : Record}
    (before : reg id = some rec) (removed : rec.phase = .removed) :
    (share pol peer reg target grants).1 id = some rec := by
  by_cases same : id = target
  · subst same
    unfold share
    simp only [before, removed, ↓reduceIte]
    split <;> exact before
  · rw [share_frame same, before]

/-- A `share` never changes any sandbox's owner or phase. -/
theorem share_preserves_owner_phase {id target : Nat} {grants : List Grant} {rec rec' : Record}
    (before : reg id = some rec) (after : (share pol peer reg target grants).1 id = some rec') :
    rec'.owner = rec.owner ∧ rec'.phase = rec.phase := by
  by_cases h : (share pol peer reg target grants).2 = .ok
  · obtain ⟨found, hfound, _, _, written⟩ := share_owner h
    rw [written] at after
    by_cases same : id = target
    · subst same
      rw [before, Option.some.injEq] at hfound
      subst hfound
      simp only [Registry.set, ↓reduceIte, Option.some.injEq] at after
      subst after
      exact ⟨rfl, rfl⟩
    · simp only [Registry.set, same, ↓reduceIte] at after
      rw [before, Option.some.injEq] at after
      subst after
      exact ⟨rfl, rfl⟩
  · rw [share_unchanged h, before, Option.some.injEq] at after
    subst after
    exact ⟨rfl, rfl⟩

/-- No process inside a sandbox can change grants. -/
theorem share_sandbox_peer_refused {id : Nat} {grants : List Grant}
    (inside : pol.sandboxUids ≤ peer.uid) :
    (share pol peer reg id grants).2 ≠ .ok := by
  cases found : reg id with
  | none => simp [share, found]
  | some rec =>
    simp [share, found, rank_sandbox inside]

/-- An unauthorized operation returns `denied` regardless of the sandbox's
phase, so a caller with insufficient role learns nothing about lifecycle state. -/
theorem dispatch_denied_phase_independent {id : Nat} {op : Op} {rec : Record} {ph : Phase}
    (found : reg id = some rec) (noRole : mayOperate pol peer rec op = false) :
    (dispatch pol peer reg (.operate id op)).2 = .denied ∧
      (dispatch pol peer (reg.set id { rec with phase := ph }) (.operate id op)).2 = .denied := by
  have rankSame : rankOf pol peer { rec with phase := ph } = rankOf pol peer rec := rfl
  have noRole' : mayOperate pol peer { rec with phase := ph } op = false := by
    simpa [mayOperate, rankSame] using noRole
  simp [dispatch, found, noRole, Registry.set, noRole']

/-! ## Multi-step reachability -/

/-- One authorization step on the registry: either a `dispatch` or a `share` by
any client. -/
inductive Step (pol : Policy) : Registry → Registry → Prop where
  | dispatch (peer : Peer) (cmd : Command) (reg : Registry) :
      Step pol reg (Authz.dispatch pol peer reg cmd).1
  | share (peer : Peer) (id : Nat) (grants : List Grant) (reg : Registry) :
      Step pol reg (Authz.share pol peer reg id grants).1

/-- Every sandbox owner stays a host user across any sequence of requests and
grant changes. -/
theorem star_owner_host {reg reg' : Registry} (reach : Star (Step pol) reg reg')
    (init : ∀ id rec, reg id = some rec → rec.owner < pol.sandboxUids) :
    ∀ id rec, reg' id = some rec → rec.owner < pol.sandboxUids :=
  Star.invariant (inv := fun r => ∀ id rec, r id = some rec → rec.owner < pol.sandboxUids)
    (fun r _ inv step => by
      cases step with
      | dispatch peer cmd _ => exact fun id rec after => owner_host inv after
      | share peer target grants _ =>
        intro id rec after
        by_cases h : (Authz.share pol peer r target grants).2 = .ok
        · obtain ⟨found, hfound, _, _, written⟩ := share_owner h
          rw [written] at after
          by_cases same : id = target
          · subst same
            simp only [Registry.set, ↓reduceIte, Option.some.injEq] at after
            subst after
            exact inv id found hfound
          · simp only [Registry.set, same, ↓reduceIte] at after
            exact inv id rec after
        · rw [share_unchanged h] at after
          exact inv id rec after)
    reach init

/-- Once removed, a sandbox stays removed forever across any sequence of
requests and grant changes. -/
theorem star_removed_permanent {reg reg' : Registry} {id : Nat} {rec : Record}
    (reach : Star (Step pol) reg reg') (before : reg id = some rec)
    (removed : rec.phase = .removed) : reg' id = some rec :=
  Star.invariant (inv := fun r => r id = some rec)
    (fun _ _ cur step => by
      cases step with
      | dispatch peer cmd _ => exact removed_permanent cur removed
      | share peer target grants _ => exact share_removed_permanent cur removed)
    reach before

/-- A sandbox's owner never changes across any sequence of requests and grant
changes. -/
theorem star_owner_stable {reg reg' : Registry} {id owner : Nat}
    (reach : Star (Step pol) reg reg')
    (hasOwner : ∃ rec, reg id = some rec ∧ rec.owner = owner) :
    ∃ rec', reg' id = some rec' ∧ rec'.owner = owner :=
  Star.invariant (inv := fun r => ∃ rec, r id = some rec ∧ rec.owner = owner)
    (fun r _ ⟨rec, hrec, hown⟩ step => by
      cases step with
      | dispatch peer cmd _ =>
        obtain ⟨rec', after⟩ := record_kept (cmd := cmd) hrec
        exact ⟨rec', after, (owner_stable hrec after).trans hown⟩
      | share peer target grants _ =>
        by_cases h : (Authz.share pol peer r target grants).2 = .ok
        · obtain ⟨found, hfound, _, _, written⟩ := share_owner h
          by_cases same : id = target
          · subst same
            rw [hrec, Option.some.injEq] at hfound
            subst hfound
            exact ⟨{ rec with access := grants }, by rw [written]; simp [Registry.set], hown⟩
          · exact ⟨rec, by rw [share_frame same, hrec], hown⟩
        · exact ⟨rec, by rw [share_unchanged h, hrec], hown⟩)
    reach hasOwner

end Sandbox.Authz
