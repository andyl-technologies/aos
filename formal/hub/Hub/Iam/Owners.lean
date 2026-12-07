import Hub.Iam.Kernel
import Hub.Iam.Replay

/-!
# Last-owner protection

An organization that nobody owns cannot be administered: no one can grant a
role, rotate a credential, or delete it. This module specifies the membership
writes that could remove an organization's last owner and proves that none
does: **every organization that exists, active or soft-deleted, has at least
one human owner.**

Only humans count. A service account may hold the owner role, but it cannot
sign in, receive a recovery link, or pass re-authentication, so an
organization whose only owner is a service account is as stranded as one with
none.

## The protocol

Each organization row carries a **guard version**. Every write to the
organization's members or lifecycle phase is one transaction that

1. compares the guard with the value the writer read (`expected`),
2. checks that the member set *after* the write still contains a human owner,
3. applies the write, and
4. sets the guard to a value never used before (`State.stamp + 1`).

The steps are: creating an organization with its founder as owner; setting a
member's role (grant, promote, demote, replace, invitation acceptance);
revoking a membership; transferring ownership; deleting a user; applying an
identity provider's role mapping at login; soft-deleting, restoring, and
purging the organization.

## Design decisions

**The check is on the result, not on the request.** Each guard asks one
question, "does the member set after this write contain a human owner?",
instead of a case analysis of who is being changed to what. A new kind of
membership write therefore cannot forget a case.

**What backs each guard.** The owner check reads the membership rows, and a
read of other rows is not a lock: under statement-snapshot isolation two
transactions that each remove a different one of two owners both see two
owners and both commit. The guard row is the backing. Every writer updates
the same row and compares its version, so one of two concurrent writers fails
the comparison and must re-read. `guard_fences` is the fact that makes this
sound: while the guard is unchanged, the whole organization row, members
included, is unchanged, so a check made against the row that was read is a
check against the row being written. `unfenced_double_revoke` is the run that
the comparison prevents. Guard values are drawn from one counter for the whole
instance, so a guard read from a purged organization never matches a later
organization that reuses the numeric identifier.

**Creation includes the first owner.** `createOrg` inserts the organization
and its founder's owner membership in one step. Creating the organization
first and granting ownership second leaves an ownerless active organization if
the process stops between the two (`split_creation_ownerless`).

**A user who is the sole owner of a soft-deleted organization cannot be
deleted.** The deletion guard ranges over every organization that still
exists, not only the active ones. The alternative, checking only active
organizations and refusing to restore an ownerless one, leaves a soft-deleted
organization that nobody can restore during the very window that exists for
restoring it. Checking only active organizations and restoring without a
check reaches an ownerless active organization
(`delete_then_restore_ownerless`). The user is not trapped: transferring
ownership or purging the organization lets the deletion proceed
(`org_can_retire`). Restoring still checks for an owner; in reachable states
that check never fails (`restore_owner_check_passes`), so an implementation
may keep it as an assertion.

**An identity provider's role mapping never removes the last owner and never
fails the login.** `loginMapping` is always allowed for an organization that
exists. It applies the mapped role when the result keeps a human owner and
otherwise leaves the membership as it was. Treating the mapping as an
ordinary role change either demotes the last owner
(`forced_mapping_ownerless`) or refuses the write and with it the sign-in of
the one person who can fix the mapping (`strict_mapping_refuses_login`).

## What an implementer must do

* Give every organization scope one guard column and make every statement
  batch that writes its memberships or its phase start by updating that row
  with `WHERE guard = expected`, expecting exactly one row.
* Evaluate "a human owner remains" against the rows as they will be after the
  batch, in the same transaction.
* Delete a principal's memberships in the same transaction that deletes the
  principal (`deleteUser` for a user, `deleteAccount` for a service account),
  so that every membership row names a live principal. This module relies on
  that: it counts a human owner row as a live human owner.
* Draw guard values from a counter that never repeats.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `Inv.initial`, `Inv.rewrite`, `Inv.step`, `Inv.reach`: the invariant holds
  in every reachable state.
* `owned_assign_owner`, `owned_handOver`, `owned_mapped`: making a human an
  owner, handing ownership over, and applying a role mapping each leave a
  human owner.
* `owned_without_account`: removing a service account's memberships removes
  no human owner, so `deleteAccount` needs no guard.
* `every_org_owned`: every organization that exists has a human owner.
* `active_org_owned`: in particular every active organization has one.
* `restore_owner_check_passes`: restoring is never refused for lack of an
  owner.
* `login_always_allowed`: a role mapping never refuses a login.
* `login_keeps_membership_when_unsafe`: a mapping that would remove the last
  owner changes no membership.
* `rows_step`: one step issues one guard value, and every row afterwards
  existed before or carries it.
* `rows_run`: after any run, each organization row is one that existed before
  or carries a guard newer than every earlier guard.
* `guard_fences`: an organization row whose guard is unchanged is unchanged.
* `org_can_retire`: every organization can be soft-deleted and purged; no
  organization is stuck.
* `split_creation_ownerless`: creating the organization and granting the
  first owner in two steps exposes an ownerless active organization.
* `delete_then_restore_ownerless`: guarding user deletion on active
  organizations only, with an unchecked restore, reaches an ownerless active
  organization; the specified guard refuses the deletion.
* `forced_mapping_ownerless`: applying a role mapping unconditionally demotes
  the last owner.
* `strict_mapping_refuses_login`: treating the mapping as an ordinary role
  change refuses it, where the specified step is allowed and keeps the owner.
* `unfenced_double_revoke`: two revocations checked against the same stale
  read remove both owners; with the guard comparison the second is refused.
-/

namespace Hub.Iam.Owners

/-! ## State -/

/-- One membership of an organization. -/
structure Member where
  /-- The principal's numeric identifier. Users and service accounts are
  numbered separately. -/
  principal : Nat
  /-- Whether the principal is a user. Service accounts are not human. -/
  human : Bool
  /-- The role held. -/
  role : Role
  deriving DecidableEq, Repr

/-- Whether an organization is in service. A purged organization has no row. -/
inductive Phase where
  /-- In service. -/
  | active
  /-- Soft-deleted: it authorizes and serves nothing, and can be restored
  until it is purged. -/
  | deleted
  deriving DecidableEq, Repr

/-- An organization with its direct memberships. -/
structure Org where
  /-- The organization's numeric identifier. A purged identifier may be
  reused. -/
  id : Nat
  /-- Whether it is in service. -/
  phase : Phase
  /-- The guard version every membership and lifecycle write compares and
  replaces. -/
  guard : Version
  /-- The direct memberships. -/
  members : List Member
  deriving DecidableEq, Repr

/-- The organizations, and the counter guard values are drawn from. -/
structure State where
  /-- The organizations that exist. -/
  orgs : List Org
  /-- The last guard value issued anywhere in the instance. -/
  stamp : Version
  deriving Repr

/-- The state with no organizations. -/
def State.initial : State := { orgs := [], stamp := 0 }

/-- Whether a membership is a human owner. -/
def Member.isOwner (m : Member) : Bool :=
  m.human && decide (m.role = .owner)

/-- Whether a membership belongs to the given principal. -/
def Member.isOf (human : Bool) (principal : Nat) (m : Member) : Bool :=
  decide (m.human = human) && decide (m.principal = principal)

/-- Whether a member list contains a human owner. -/
def owned (members : List Member) : Bool :=
  members.any Member.isOwner

/-- The members without the given principal. -/
def without (human : Bool) (principal : Nat) (members : List Member) : List Member :=
  members.filter fun m => !m.isOf human principal

/-- The members after the given principal is given `role`, replacing any
membership it had. -/
def assign (human : Bool) (principal : Nat) (role : Role) (members : List Member) :
    List Member :=
  without human principal members ++ [⟨principal, human, role⟩]

/-- The members after ownership moves from one user to another: the source's
membership is removed and the recipient becomes an owner. -/
def handOver (source recipient : Nat) (members : List Member) : List Member :=
  assign true recipient .owner (without true source members)

/-- The members after an identity provider maps a user to `role`: the mapping
is applied if a human owner remains, and ignored otherwise. -/
def mapped (user : Nat) (role : Role) (members : List Member) : List Member :=
  if owned (assign true user role members) then assign true user role members else members

/-! ## Steps -/

/-- One membership or lifecycle write. Each is one transaction. -/
inductive Event where
  /-- Create an organization with `founder` as its owner. -/
  | createOrg (org founder : Nat)
  /-- Give a principal a role, replacing any role it had. Grant, promote,
  demote, replace, and invitation acceptance are all this step. -/
  | setRole (org principal : Nat) (human : Bool) (role : Role) (expected : Version)
  /-- Remove a principal's membership. -/
  | revoke (org principal : Nat) (human : Bool) (expected : Version)
  /-- Move ownership from one user to another. -/
  | transfer (org source recipient : Nat) (expected : Version)
  /-- Delete a user and with it every membership the user holds. -/
  | deleteUser (user : Nat)
  /-- Delete a service account and with it every membership it holds. -/
  | deleteAccount (account : Nat)
  /-- Apply an identity provider's role mapping for a user who is signing in. -/
  | loginMapping (org user : Nat) (role : Role)
  /-- Soft-delete an organization. -/
  | softDelete (org : Nat) (expected : Version)
  /-- Restore a soft-deleted organization. -/
  | restore (org : Nat) (expected : Version)
  /-- Purge a soft-deleted organization. `Hub.Iam.Gate` adds the grace
  window that must pass first. -/
  | purge (org : Nat)
  deriving DecidableEq, Repr

/-- The organization `org` exists, and every row for it satisfies `cond`. -/
def Holds (s : State) (org : Nat) (cond : Org → Bool) : Prop :=
  (∃ row ∈ s.orgs, row.id = org) ∧ ∀ row ∈ s.orgs, row.id = org → cond row = true

/-- `Holds` is decided by looking through the organizations. -/
instance (s : State) (org : Nat) (cond : Org → Bool) : Decidable (Holds s org cond) := by
  unfold Holds; infer_instance

/-- When a step may happen. Every guard that names `expected` is backed by
the compare-and-swap on the organization's guard row; `createOrg` is backed
by the unique key on the organization identifier; `deleteUser` and
`deleteAccount` update the guard row of every organization the principal
belongs to; `loginMapping` and
`purge` update the guard row and evaluate their condition in that update. -/
def Allowed (s : State) : Event → Prop
  | .createOrg org _ => ∀ row ∈ s.orgs, row.id ≠ org
  | .setRole org principal human role expected =>
    Holds s org fun row =>
      decide (row.guard = expected) && owned (assign human principal role row.members)
  | .revoke org principal human expected =>
    Holds s org fun row =>
      decide (row.guard = expected) && owned (without human principal row.members)
  | .transfer org source recipient expected =>
    Holds s org fun row =>
      decide (row.guard = expected) && decide (source ≠ recipient) &&
        row.members.any fun m => m.isOwner && m.isOf true source
  | .deleteUser user => ∀ row ∈ s.orgs, owned (without true user row.members) = true
  | .deleteAccount _ => True
  | .loginMapping org _ _ => ∃ row ∈ s.orgs, row.id = org
  | .softDelete org expected =>
    Holds s org fun row => decide (row.guard = expected) && decide (row.phase = .active)
  | .restore org expected =>
    Holds s org fun row =>
      decide (row.guard = expected) && decide (row.phase = .deleted) && owned row.members
  | .purge org => Holds s org fun row => decide (row.phase = .deleted)

/-- The state after every row selected by `hit` is rewritten by `change` and
given a fresh guard. -/
def State.rewrite (s : State) (hit : Org → Bool) (change : Org → Phase × List Member) : State :=
  { orgs := s.orgs.map fun row =>
      if hit row then ⟨row.id, (change row).1, s.stamp + 1, (change row).2⟩ else row
    stamp := s.stamp + 1 }

/-- The state after the members of organization `org` become `change`. -/
def State.setMembers (s : State) (org : Nat) (change : List Member → List Member) : State :=
  s.rewrite (fun row => decide (row.id = org)) fun row => (row.phase, change row.members)

/-- The state after organization `org` enters `phase`. -/
def State.setPhase (s : State) (org : Nat) (phase : Phase) : State :=
  s.rewrite (fun row => decide (row.id = org)) fun row => (phase, row.members)

/-- What a step does. -/
def apply (s : State) : Event → State
  | .createOrg org founder =>
    { orgs := s.orgs ++ [⟨org, .active, s.stamp + 1, [⟨founder, true, .owner⟩]⟩]
      stamp := s.stamp + 1 }
  | .setRole org principal human role _ => s.setMembers org (assign human principal role)
  | .revoke org principal human _ => s.setMembers org (without human principal)
  | .transfer org source recipient _ => s.setMembers org (handOver source recipient)
  | .deleteUser user =>
    s.rewrite (fun row => row.members.any (Member.isOf true user)) fun row =>
      (row.phase, without true user row.members)
  | .deleteAccount account =>
    s.rewrite (fun row => row.members.any (Member.isOf false account)) fun row =>
      (row.phase, without false account row.members)
  | .loginMapping org user role => s.setMembers org (mapped user role)
  | .softDelete org _ => s.setPhase org .deleted
  | .restore org _ => s.setPhase org .active
  | .purge org =>
    { orgs := s.orgs.filter fun row => decide (row.id ≠ org), stamp := s.stamp + 1 }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- No organization has this identifier. -/
  | noSuchOrg
  /-- Create: the identifier is taken. -/
  | orgExists
  /-- The guard is not the value the writer read; re-read and retry. -/
  | guardMoved
  /-- The write would leave the organization without a human owner. -/
  | lastOwner
  /-- Transfer: the source is not a human owner, or is the recipient. -/
  | notOwner
  /-- The organization is not in the phase this step needs. -/
  | wrongPhase
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- Whether every row of organization `org` satisfies `cond`. -/
def every (s : State) (org : Nat) (cond : Org → Bool) : Bool :=
  s.orgs.all fun row => !decide (row.id = org) || cond row

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .createOrg _ _ => .orgExists
  | .setRole org _ _ _ expected =>
    firstFailure .lastOwner
      [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg),
       (every s org fun row => decide (row.guard = expected), .guardMoved)]
  | .revoke org _ _ expected =>
    firstFailure .lastOwner
      [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg),
       (every s org fun row => decide (row.guard = expected), .guardMoved)]
  | .transfer org _ _ expected =>
    firstFailure .notOwner
      [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg),
       (every s org fun row => decide (row.guard = expected), .guardMoved)]
  | .deleteUser _ => .lastOwner
  | .deleteAccount _ => .noSuchOrg
  | .loginMapping _ _ _ => .noSuchOrg
  | .softDelete org expected =>
    firstFailure .wrongPhase
      [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg),
       (every s org fun row => decide (row.guard = expected), .guardMoved)]
  | .restore org expected =>
    firstFailure .lastOwner
      [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg),
       (every s org fun row => decide (row.guard = expected), .guardMoved),
       (every s org fun row => decide (row.phase = .deleted), .wrongPhase)]
  | .purge org =>
    firstFailure .wrongPhase [(s.orgs.any fun row => decide (row.id = org), .noSuchOrg)]

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay check apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) : Star Step s (run s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## The invariant -/

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every organization that exists has a human owner. -/
  hasOwner : ∀ row ∈ s.orgs, owned row.members = true
  /-- No guard is newer than the counter guards are drawn from. -/
  stamped : ∀ row ∈ s.orgs, row.guard ≤ s.stamp
  /-- An identifier names one organization row. -/
  keyed : ∀ a ∈ s.orgs, ∀ b ∈ s.orgs, a.id = b.id → a = b

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial]⟩

/-- A rewrite preserves the invariant when every rewritten row keeps a human
owner. -/
theorem Inv.rewrite {s : State} (inv : Inv s) {hit : Org → Bool}
    {change : Org → Phase × List Member}
    (keeps : ∀ row ∈ s.orgs, hit row = true → owned (change row).2 = true) :
    Inv (s.rewrite hit change) := by
  refine ⟨?_, ?_, ?_⟩
  · intro row mem
    simp only [State.rewrite, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases selected : hit old = true
    · simpa [selected] using keeps old held selected
    · simpa [selected] using inv.hasOwner old held
  · intro row mem
    simp only [State.rewrite, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases selected : hit old = true
    · simp [selected, State.rewrite]
    · have := inv.stamped old held
      simp only [selected, State.rewrite]
      exact Nat.le_succ_of_le this
  · intro a memA b memB same
    simp only [State.rewrite, List.mem_map] at memA memB
    obtain ⟨oldA, heldA, rfl⟩ := memA
    obtain ⟨oldB, heldB, rfl⟩ := memB
    have ids : oldA.id = oldB.id := by
      by_cases selectedA : hit oldA = true <;> by_cases selectedB : hit oldB = true <;>
        simpa [selectedA, selectedB] using same
    rw [inv.keyed oldA heldA oldB heldB ids]

/-- An assignment that makes a human an owner yields an owned member list. -/
theorem owned_assign_owner (principal : Nat) (members : List Member) :
    owned (assign true principal .owner members) = true := by
  simp [owned, assign, Member.isOwner]

/-- A handed-over member list has a human owner: the recipient. -/
theorem owned_handOver (source recipient : Nat) (members : List Member) :
    owned (handOver source recipient members) = true :=
  owned_assign_owner recipient _

/-- A mapped member list is owned whenever the list it came from was. -/
theorem owned_mapped {user : Nat} {role : Role} {members : List Member}
    (had : owned members = true) : owned (mapped user role members) = true := by
  unfold mapped
  split
  · assumption
  · exact had

/-- Removing a service account's membership leaves the human owners as they
were: only users count as owners. -/
theorem owned_without_account (account : Nat) (members : List Member) :
    owned (without false account members) = owned members := by
  simp only [owned, without, List.any_filter]
  congr 1
  funext m
  cases human : m.human <;> simp [Member.isOf, Member.isOwner, human]

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | createOrg org founder =>
    refine ⟨?_, ?_, ?_⟩
    · intro row mem
      simp only [apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | rfl
      · exact inv.hasOwner row old
      · rfl
    · intro row mem
      simp only [apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | rfl
      · exact Nat.le_succ_of_le (inv.stamped row old)
      · exact Nat.le_refl _
    · intro a memA b memB same
      simp only [apply, List.mem_append, List.mem_singleton] at memA memB
      rcases memA with oldA | rfl <;> rcases memB with oldB | rfl
      · exact inv.keyed a oldA b oldB same
      · exact absurd same (allowed a oldA)
      · exact absurd same.symm (allowed b oldB)
      · rfl
  | setRole org principal human role expected =>
    refine inv.rewrite fun row held selected => ?_
    have := allowed.2 row held (by simpa using selected)
    simp only [Bool.and_eq_true] at this
    exact this.2
  | revoke org principal human expected =>
    refine inv.rewrite fun row held selected => ?_
    have := allowed.2 row held (by simpa using selected)
    simp only [Bool.and_eq_true] at this
    exact this.2
  | transfer org source recipient expected =>
    exact inv.rewrite fun row _ _ => owned_handOver source recipient row.members
  | deleteUser user => exact inv.rewrite fun row held _ => allowed row held
  | deleteAccount account =>
    exact inv.rewrite fun row held _ => by
      rw [owned_without_account]
      exact inv.hasOwner row held
  | loginMapping org user role =>
    exact inv.rewrite fun row held _ => owned_mapped (inv.hasOwner row held)
  | softDelete org expected => exact inv.rewrite fun row held _ => inv.hasOwner row held
  | restore org expected => exact inv.rewrite fun row held _ => inv.hasOwner row held
  | purge org =>
    refine ⟨?_, ?_, ?_⟩
    · intro row mem
      exact inv.hasOwner row (List.mem_filter.mp mem).1
    · intro row mem
      exact Nat.le_succ_of_le (inv.stamped row (List.mem_filter.mp mem).1)
    · intro a memA b memB same
      exact inv.keyed a (List.mem_filter.mp memA).1 b (List.mem_filter.mp memB).1 same

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star Step s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step) (fun _ _ held step => Inv.step held step) run inv

/-! ## Safety -/

/-- Every organization that exists has a human owner. -/
theorem every_org_owned {s : State} (run : Star Step State.initial s) :
    ∀ row ∈ s.orgs, ∃ m ∈ row.members, m.human = true ∧ m.role = .owner := by
  intro row held
  have := (Inv.initial.reach run).hasOwner row held
  simp only [owned, List.any_eq_true, Member.isOwner, Bool.and_eq_true,
    decide_eq_true_eq] at this
  exact this

/-- Every active organization has a human owner. -/
theorem active_org_owned {s : State} (run : Star Step State.initial s) :
    ∀ row ∈ s.orgs, row.phase = .active → ∃ m ∈ row.members, m.human = true ∧ m.role = .owner :=
  fun row held _ => every_org_owned run row held

/-- Restoring a soft-deleted organization is never refused for lack of an
owner: when the guard and the phase match, the step is allowed. -/
theorem restore_owner_check_passes {s : State} (inv : Inv s) {org : Nat} {expected : Version}
    (ready : Holds s org fun row => decide (row.guard = expected) && decide (row.phase = .deleted)) :
    Allowed s (.restore org expected) := by
  refine ⟨ready.1, fun row held same => ?_⟩
  simp only [ready.2 row held same, inv.hasOwner row held, Bool.and_self]

/-- A role mapping is allowed for every organization that exists: the login
that carries it is never refused by last-owner protection. -/
theorem login_always_allowed {s : State} {org : Nat} (user : Nat) (role : Role)
    (exist : ∃ row ∈ s.orgs, row.id = org) : Allowed s (.loginMapping org user role) :=
  exist

/-- A mapping that would leave no human owner changes no membership. -/
theorem login_keeps_membership_when_unsafe {user : Nat} {role : Role} {members : List Member}
    (loses : owned (assign true user role members) = false) :
    mapped user role members = members := by
  simp [mapped, loses]

/-! ## The guard fences a read -/

/-- One step issues one guard value, and every row afterwards either existed
before or carries that value. -/
theorem rows_step {s t : State} (step : Step s t) :
    t.stamp = s.stamp + 1 ∧ ∀ row ∈ t.orgs, row ∈ s.orgs ∨ row.guard = s.stamp + 1 := by
  have rewritten : ∀ (hit : Org → Bool) (change : Org → Phase × List Member),
      (s.rewrite hit change).stamp = s.stamp + 1 ∧
        ∀ row ∈ (s.rewrite hit change).orgs, row ∈ s.orgs ∨ row.guard = s.stamp + 1 := by
    intro hit change
    refine ⟨rfl, fun row mem => ?_⟩
    simp only [State.rewrite, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases selected : hit old = true
    · exact .inr (by simp [selected])
    · exact .inl (by simpa [selected] using held)
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | createOrg org founder =>
    refine ⟨rfl, fun row mem => ?_⟩
    simp only [apply, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | rfl
    · exact .inl old
    · exact .inr rfl
  | purge org => exact ⟨rfl, fun row mem => .inl (List.mem_filter.mp mem).1⟩
  | setRole org principal human role expected => exact rewritten _ _
  | revoke org principal human expected => exact rewritten _ _
  | transfer org source recipient expected => exact rewritten _ _
  | deleteUser user => exact rewritten _ _
  | deleteAccount account => exact rewritten _ _
  | loginMapping org user role => exact rewritten _ _
  | softDelete org expected => exact rewritten _ _
  | restore org expected => exact rewritten _ _

/-- After any run, each row either existed at the start or carries a guard
newer than every guard issued by then. -/
theorem rows_run {s t : State} (run : Star Step s t) :
    s.stamp ≤ t.stamp ∧ ∀ row ∈ t.orgs, row ∈ s.orgs ∨ s.stamp < row.guard := by
  induction run with
  | refl => exact ⟨Nat.le_refl _, fun row held => .inl held⟩
  | tail _ step ih =>
    obtain ⟨stamped, rows⟩ := rows_step step
    refine ⟨by rw [stamped]; exact Nat.le_succ_of_le ih.1, fun row mem => ?_⟩
    rcases rows row mem with old | fresh
    · exact ih.2 row old
    · exact .inr (by rw [fresh]; exact Nat.lt_succ_of_le ih.1)

/-- A writer that read an organization row and later finds the same guard is
looking at the same row: no membership or lifecycle write happened in
between. This is what lets the owner check be made against the row that was
read. -/
theorem guard_fences {s t : State} (inv : Inv s) (run : Star Step s t) {read current : Org}
    (wasRead : read ∈ s.orgs) (isCurrent : current ∈ t.orgs) (sameOrg : read.id = current.id)
    (sameGuard : read.guard = current.guard) : current = read := by
  rcases (rows_run run).2 current isCurrent with old | newer
  · exact (inv.keyed read wasRead current old sameOrg).symm
  · exact absurd (sameGuard ▸ inv.stamped read wasRead) (Nat.not_le_of_gt newer)

/-! ## Every organization can be retired -/

/-- Every organization can be soft-deleted and then purged, so no
organization, and no user held back by owning one, is stuck. -/
theorem org_can_retire {s : State} (inv : Inv s) {row : Org} (held : row ∈ s.orgs) :
    CanReach Step (fun t => ∀ other ∈ t.orgs, other.id ≠ row.id) s := by
  have only : ∀ other ∈ s.orgs, other.id = row.id → other = row :=
    fun other mem same => inv.keyed other mem row held same
  have purgeable : ∀ u : State, (∃ other ∈ u.orgs, other.id = row.id) →
      (∀ other ∈ u.orgs, other.id = row.id → other.phase = .deleted) →
      CanReach Step (fun t => ∀ other ∈ t.orgs, other.id ≠ row.id) u := by
    intro u exist gone
    refine .after ⟨.purge row.id, ⟨exist, fun other mem same => by simp [gone other mem same]⟩,
      rfl⟩ (.now fun other mem => ?_)
    simpa using (List.mem_filter.mp mem).2
  cases phase : row.phase with
  | deleted =>
    exact purgeable s ⟨row, held, rfl⟩ fun other mem same => by rw [only other mem same, phase]
  | active =>
    refine .after ⟨.softDelete row.id row.guard,
      ⟨⟨row, held, rfl⟩, fun other mem same => by simp [only other mem same, phase]⟩, rfl⟩ ?_
    refine purgeable _ ?_ ?_
    · exact ⟨⟨row.id, .deleted, s.stamp + 1, row.members⟩,
        List.mem_map.mpr ⟨row, held, by simp⟩, rfl⟩
    · intro other mem same
      simp only [apply, State.setPhase, State.rewrite, List.mem_map] at mem
      obtain ⟨old, _, rfl⟩ := mem
      by_cases selected : old.id = row.id
      · simp [selected]
      · simp only [selected, decide_false, Bool.false_eq_true, ite_false] at same

/-! ## Why each rule is there -/

/-- The first half of a two-step creation: the organization exists and its
founder's membership has not been written yet. -/
def createBare (s : State) (org : Nat) : State :=
  { orgs := s.orgs ++ [⟨org, .active, s.stamp + 1, []⟩], stamp := s.stamp + 1 }

/-- Creating the organization and granting the first owner in two steps
exposes an active organization with no owner; a process that stops between
the two leaves it that way. -/
theorem split_creation_ownerless :
    ∃ row ∈ (createBare State.initial 1).orgs, row.phase = .active ∧ owned row.members = false := by
  decide

/-- The user-deletion guard that looks only at active organizations. -/
def deleteAllowedActiveOnly (s : State) (user : Nat) : Prop :=
  ∀ row ∈ s.orgs, row.phase = .active → owned (without true user row.members) = true

/-- `deleteAllowedActiveOnly` is decided by looking through the organizations. -/
instance (s : State) (user : Nat) : Decidable (deleteAllowedActiveOnly s user) := by
  unfold deleteAllowedActiveOnly; infer_instance

/-- User 7 has founded organization 1. Its guard is 1. -/
def founded : State := apply State.initial (.createOrg 1 7)

/-- Organization 1 has been soft-deleted by its founder. Its guard is 2. -/
def retired : State := apply founded (.softDelete 1 1)

/-- User 8 has been made a second owner of organization 1. Its guard is 2. -/
def shared : State := apply founded (.setRole 1 8 true .owner 1)

/-- User 7 founds organization 1 and soft-deletes it. A deletion guard that
looks only at active organizations then lets user 7 be deleted, and restoring
the organization brings back an active organization with no owner. The
specified guard refuses the deletion. -/
theorem delete_then_restore_ownerless :
    Allowed State.initial (.createOrg 1 7) ∧ Allowed founded (.softDelete 1 1) ∧
      deleteAllowedActiveOnly retired 7 ∧
      (∃ row ∈ (apply (apply retired (.deleteUser 7)) (.restore 1 3)).orgs,
        row.phase = .active ∧ owned row.members = false) ∧
      ¬ Allowed retired (.deleteUser 7) := by
  decide

/-- Applying an identity provider's mapping unconditionally demotes the sole
owner and leaves the organization without one. -/
theorem forced_mapping_ownerless :
    ∃ row ∈ (founded.setMembers 1 (assign true 7 .viewer)).orgs,
      row.phase = .active ∧ owned row.members = false := by
  decide

/-- Treating the mapping as an ordinary role change refuses it, which fails
the sole owner's sign-in. The specified step is allowed and leaves the owner
in place. -/
theorem strict_mapping_refuses_login :
    ¬ Allowed founded (.setRole 1 7 true .viewer 1) ∧
      Allowed founded (.loginMapping 1 7 .viewer) ∧
      ∀ row ∈ (apply founded (.loginMapping 1 7 .viewer)).orgs,
        row.members = [⟨7, true, .owner⟩] := by
  decide

/-- Users 7 and 8 own organization 1. Two writers read the row and each
checks that revoking one owner leaves the other. Both checks pass against the
row that was read, and applying both leaves no owner. With the guard
comparison the first revocation changes the guard and the second, still
naming the guard it read, is refused. -/
theorem unfenced_double_revoke :
    (∀ row ∈ shared.orgs, owned (without true 7 row.members) = true ∧
        owned (without true 8 row.members) = true) ∧
      (∃ row ∈ ((apply shared (.revoke 1 7 true 2)).setMembers 1 (without true 8)).orgs,
        row.phase = .active ∧ owned row.members = false) ∧
      Allowed shared (.revoke 1 7 true 2) ∧
      ¬ Allowed (apply shared (.revoke 1 7 true 2)) (.revoke 1 8 true 2) := by
  decide

end Hub.Iam.Owners
