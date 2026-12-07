import Hub.Iam.Kernel
import Hub.Iam.Replay
import Hub.Sql.Guard

/-!
# The ceiling on membership management

Managing memberships is itself a permission (`members.manage`), and an admin
holds it without holding everything. Unless the membership writes are capped,
an admin can hand out, or take for itself, authority it was never given. This
module specifies the cap and proves that under it no membership step creates
authority: whatever a principal can do after the step, it or the acting
principal could already do before.

## The rule

An actor may give a principal `desired` at a scope, replacing `current` (either
may be absent: a first grant has no current role, a revocation no desired
one), exactly when all of these hold of the actor's grants on the scope's
ancestor closure, read in the same transaction as the write:

1. the actor may manage members there (`members.manage`);
2. the role being replaced or removed does not outrank the actor
   (`Role.rank`), so nobody demotes or removes a superior;
3. the role being given does not outrank the actor;
4. **every permission the role being given confers is one the actor itself
   holds at that scope.**

Rules 2 and 3 are the rank ceiling. Because only the owner role has the top
rank, they include "only an owner changes an owner membership".

## Design decisions

**Rank alone is not a ceiling.** The role table is not ordered by rank: a
maintainer publishes, advances channels, and manages the key roster, and an
admin, who outranks the maintainer, does none of those. Under rules 1 to 3
alone an admin may make itself a maintainer on a project beneath its
organization, which rank permits, and then publish there
(`rank_ceiling_escalates`). The separation of release authority from
administrative authority, which the kernel proves of the table, would be one
membership write away from void. Rule 4 closes it: the test is on the
permissions conferred, so it stays right whatever the table becomes.

**Rule 4 already implies rule 3 for today's table**
(`containment_implies_rank`): each role confers a permission that only roles of
at least its rank confer. Rule 3 is kept in the guard because it is what the
refusal message reports and because it must keep holding if a later table
gives a low-ranked role an unusual permission.

**Revocation is capped by rank only.** Removing a role confers nothing, so
rule 4 has nothing to test. Rule 2 still applies: an admin cannot remove an
owner.

**No actor is exempt.** The rule is the same for an owner. An owner passes it
for every role at every scope it covers (`owner_may_manage`), so there is no
separate "IAM administrator" path that could be reached by mistake.

## What backs each guard

The actor's grants are rows other than the one being written, so reading them
is not a lock. Every membership write compares and advances the guard version
of the scope it writes (`Hub.Iam.Owners`). A ceiling check that rests on the
actor's grant at a scope names that scope's guard version in the same
transaction, so a concurrent demotion of the actor fails one of the two
transactions. The role being replaced is compared on the membership row
itself.

## Theorems

* `mayManage_iff`: the decision is exactly the four rules.
* `mayManage_manager`, `mayManage_current_rank`, `mayManage_desired_rank`,
  `mayManage_contained`: each rule follows from an accepted decision.
* `containment_implies_rank`: over the role table, holding every permission of
  a role implies holding a role of at least its rank.
* `owner_only_touches_owner`: only an actor with an owner grant gives,
  replaces, or removes an owner membership.
* `owner_may_manage`: an owner may make every membership change at every scope
  it covers, so membership management is never stuck while an owner exists.
* `guards_backed`: every guard of a membership change is backed.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `grants_after`: after a step a principal's grants are its old grants and at
  most the one the step gave it.
* `step_no_new_authority`: whatever a principal may do after a step, it or the
  actor could do before.
* `coalition_never_gains`: no run of steps by a set of actors gives any of
  them a permission none of them had.
* `actor_never_gains`: no sequence of membership steps by one actor gives that
  actor a permission it did not start with.
* `authority_never_appears`: in any run, a permission some principal holds at
  the end was held by some principal at the start.
* `actor_rank_never_rises`: no sequence of steps by one actor raises that
  actor's rank at any scope.
* `rank_ceiling_escalates`: under the rank rules alone, an admin gains the
  publish permission by one membership write; the specified rule refuses it.
* `stepBy_run`, `step_run`: the one-step results extend to runs.
-/

namespace Hub.Iam.Ceiling

/-! ## The decision -/

/-- Whether some grant on the closure carries a role of at least the given
rank. -/
def holdsRank (grants : List Grant) (ctx : Context) (rank : Nat) : Bool :=
  grants.any fun grant => ctx.covers grant.1 && decide (rank ≤ grant.2.rank)

/-- Whether the grants allow every permission a role confers. -/
def contains (grants : List Grant) (ctx : Context) (role : Role) : Bool :=
  (roleGrants role).all fun permission => allow grants permission ctx

/-- Whether an actor holding `actor` may replace `current` by `desired` for a
principal at the target of `ctx`. An absent `current` is a first grant; an
absent `desired` is a revocation. -/
def mayManage (actor : List Grant) (ctx : Context) (current desired : Option Role) : Bool :=
  allow actor .membersManage ctx &&
    current.all (fun role => holdsRank actor ctx role.rank) &&
    desired.all (fun role => holdsRank actor ctx role.rank) &&
    desired.all (contains actor ctx)

/-- The decision is exactly the four rules. -/
theorem mayManage_iff {actor : List Grant} {ctx : Context} {current desired : Option Role} :
    mayManage actor ctx current desired = true ↔
      allow actor .membersManage ctx = true ∧
        (∀ role, current = some role → holdsRank actor ctx role.rank = true) ∧
        (∀ role, desired = some role → holdsRank actor ctx role.rank = true) ∧
        (∀ role, desired = some role → contains actor ctx role = true) := by
  cases current <;> cases desired <;> simp [mayManage, and_assoc]

/-- An accepted change was made by an actor that may manage members at the
scope. -/
theorem mayManage_manager {actor : List Grant} {ctx : Context} {current desired : Option Role}
    (may : mayManage actor ctx current desired = true) :
    allow actor .membersManage ctx = true :=
  (mayManage_iff.mp may).1

/-- An accepted change replaces or removes only a role that some grant of the
actor on the closure matches or outranks. -/
theorem mayManage_current_rank {actor : List Grant} {ctx : Context} {role : Role}
    {desired : Option Role} (may : mayManage actor ctx (some role) desired = true) :
    ∃ grant ∈ actor, grant.1 ∈ ctx.ancestors ∧ role.rank ≤ grant.2.rank := by
  have held := (mayManage_iff.mp may).2.1 role rfl
  simpa [holdsRank, Context.covers] using held

/-- An accepted change gives only a role that some grant of the actor on the
closure matches or outranks. -/
theorem mayManage_desired_rank {actor : List Grant} {ctx : Context} {current : Option Role}
    {role : Role} (may : mayManage actor ctx current (some role) = true) :
    ∃ grant ∈ actor, grant.1 ∈ ctx.ancestors ∧ role.rank ≤ grant.2.rank := by
  have held := (mayManage_iff.mp may).2.2.1 role rfl
  simpa [holdsRank, Context.covers] using held

/-- An accepted change gives only a role every permission of which the actor
holds at the scope. -/
theorem mayManage_contained {actor : List Grant} {ctx : Context} {current : Option Role}
    {role : Role} (may : mayManage actor ctx current (some role) = true)
    {permission : Permission} (conferred : permission ∈ roleGrants role) :
    allow actor permission ctx = true := by
  have held := (mayManage_iff.mp may).2.2.2 role rfl
  simp only [contains, List.all_eq_true] at held
  exact held permission conferred

/-- Over the role table, an actor that holds every permission of a role holds
a role of at least its rank on the closure: each role confers a permission
that no lower-ranked role confers. -/
theorem containment_implies_rank {actor : List Grant} {ctx : Context} {role : Role}
    (contained : contains actor ctx role = true) : holdsRank actor ctx role.rank = true := by
  simp only [contains, List.all_eq_true] at contained
  have witness : ∀ permission, permission ∈ roleGrants role →
      (∀ held : Role, permission ∈ roleGrants held → role.rank ≤ held.rank) →
      holdsRank actor ctx role.rank = true := by
    intro permission conferred ranked
    obtain ⟨grant, mem, covered, has⟩ := allow_iff.mp (contained permission conferred)
    simp only [holdsRank, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, Context.covers,
      List.contains_iff_mem]
    exact ⟨grant, mem, covered, ranked grant.2 has⟩
  cases role with
  | owner => exact witness .iamAdmin (by decide) (fun held => by cases held <;> decide)
  | admin => exact witness .membersManage (by decide) (fun held => by cases held <;> decide)
  | maintainer => exact witness .publish (by decide) (fun held => by cases held <;> decide)
  | developer => exact witness .tokensSelf (by decide) (fun held => by cases held <;> decide)
  | viewer => exact witness .read (by decide) (fun held => by cases held <;> decide)

/-- Only an actor that holds an owner grant on the closure gives, replaces, or
removes an owner membership. -/
theorem owner_only_touches_owner {actor : List Grant} {ctx : Context}
    {current desired : Option Role} (may : mayManage actor ctx current desired = true)
    (touches : current = some .owner ∨ desired = some .owner) :
    ∃ scope ∈ ctx.ancestors, (scope, Role.owner) ∈ actor := by
  have ranked : holdsRank actor ctx Role.owner.rank = true := by
    rcases touches with here | here
    · exact (mayManage_iff.mp may).2.1 .owner here
    · exact (mayManage_iff.mp may).2.2.1 .owner here
  simp only [holdsRank, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, Context.covers,
    List.contains_iff_mem] at ranked
  obtain ⟨⟨scope, role⟩, mem, covered, top⟩ := ranked
  have same : role = .owner := by
    cases role <;> simp [Role.rank] at top ⊢
  exact ⟨scope, covered, same ▸ mem⟩

/-- An owner may make every membership change at every scope it covers. While
an organization has an owner, its memberships can always be changed. -/
theorem owner_may_manage {actor : List Grant} {ctx : Context} {scope : Scope}
    (held : (scope, Role.owner) ∈ actor) (covered : scope ∈ ctx.ancestors)
    (current desired : Option Role) : mayManage actor ctx current desired = true := by
  have top : ∀ role : Role, holdsRank actor ctx role.rank = true := by
    intro role
    simp only [holdsRank, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, Context.covers,
      List.contains_iff_mem]
    exact ⟨(scope, .owner), held, covered, by cases role <;> simp [Role.rank]⟩
  refine mayManage_iff.mpr ⟨owner_on_ancestor_allows held covered _, fun role _ => top role,
    fun role _ => top role, fun role _ => ?_⟩
  simp only [contains, List.all_eq_true]
  exact fun permission _ => owner_on_ancestor_allows held covered permission

/-- The guards of one membership change and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "change membership", guard := "the actor may manage members at the scope",
     backing := .sharedGuardRow, row := "the guard version of the scope holding the actor's grant" },
   { transition := "change membership", guard := "the actor's rank covers the roles involved",
     backing := .sharedGuardRow, row := "the guard version of the scope holding the actor's grant" },
   { transition := "change membership",
     guard := "the actor holds every permission the new role confers",
     backing := .sharedGuardRow, row := "the guard version of the scope holding the actor's grant" },
   { transition := "change membership", guard := "the role being replaced is the one read",
     backing := .compareAndSwap, row := "the membership row" }]

/-- Every guard of a membership change is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-! ## Membership steps -/

/-- A role held by a principal at a scope. -/
structure Membership where
  /-- The principal. -/
  principal : Nat
  /-- The scope the role is held at. -/
  scope : Scope
  /-- The role. -/
  role : Role
  deriving DecidableEq, Repr

/-- The membership table. -/
abbrev State := List Membership

/-- One membership write by an acting principal. -/
inductive Event where
  /-- Give `principal` the role at the scope, replacing any role it holds
  there. -/
  | set (actor principal : Nat) (scope : Scope) (role : Role)
  /-- Remove the role `principal` holds at the scope. -/
  | remove (actor principal : Nat) (scope : Scope)
  deriving DecidableEq, Repr

/-- The principal that performs a step. -/
def Event.actor : Event → Nat
  | .set actor _ _ _ => actor
  | .remove actor _ _ => actor

/-- The grants a principal holds. -/
def grantsOf (s : State) (principal : Nat) : List Grant :=
  (s.filter fun m => decide (m.principal = principal)).map fun m => (m.scope, m.role)

/-- The role a principal holds at a scope, if any. -/
def current (s : State) (principal : Nat) (scope : Scope) : Option Role :=
  (s.find? fun m => decide (m.principal = principal) && decide (m.scope = scope)).map (·.role)

/-- The memberships other than the one a principal holds at a scope. -/
def others (principal : Nat) (scope : Scope) (s : State) : State :=
  s.filter fun m => !(decide (m.principal = principal) && decide (m.scope = scope))

variable (tree : Scope → List Scope)

/-- The context of a scope under the given ancestor closures. -/
def ctxOf (scope : Scope) : Context :=
  { target := scope, ancestors := tree scope }

/-- When a step may happen: the actor passes the ceiling on its own grants,
and a removal names a membership that exists. -/
def Allowed (s : State) : Event → Prop
  | .set actor principal scope role =>
    mayManage (grantsOf s actor) (ctxOf tree scope) (current s principal scope) (some role) = true
  | .remove actor principal scope =>
    (current s principal scope).isSome = true ∧
      mayManage (grantsOf s actor) (ctxOf tree scope) (current s principal scope) none = true

/-- What a step does. -/
def apply (s : State) : Event → State
  | .set _ principal scope role => others principal scope s ++ [⟨principal, scope, role⟩]
  | .remove _ principal scope => others principal scope s

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed tree s e ∧ t = apply s e

/-- A step taken by the given actor. -/
def StepBy (actor : Nat) (s t : State) : Prop :=
  ∃ e, e.actor = actor ∧ Allowed tree s e ∧ t = apply s e

/-- A step taken by one of a set of actors. -/
def StepIn (actors : Nat → Prop) (s t : State) : Prop :=
  ∃ e, actors e.actor ∧ Allowed tree s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- The actor may not manage members at the scope. -/
  | notManager
  /-- Remove: the principal holds no role at the scope. -/
  | noSuchMembership
  /-- The role being replaced or removed outranks the actor. -/
  | aboveActor
  /-- The role being given outranks the actor. -/
  | grantAboveActor
  /-- The role being given confers a permission the actor does not hold. -/
  | exceedsAuthority
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed tree s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .set actor principal scope role =>
    firstFailure .exceedsAuthority
      [(allow (grantsOf s actor) .membersManage (ctxOf tree scope), .notManager),
       ((current s principal scope).all fun held =>
          holdsRank (grantsOf s actor) (ctxOf tree scope) held.rank, .aboveActor),
       (holdsRank (grantsOf s actor) (ctxOf tree scope) role.rank, .grantAboveActor)]
  | .remove actor principal scope =>
    firstFailure .aboveActor
      [((current s principal scope).isSome, .noSuchMembership),
       (allow (grantsOf s actor) .membersManage (ctxOf tree scope), .notManager)]

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tree s e then .ok () else .error (reason tree s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check tree s e = .ok () ↔ Allowed tree s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tree) apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) : Star (Step tree) s (run tree s events).2 :=
  replay_reaches (fun _ _ => (check_iff tree).mp) s events

/-! ## No step creates authority -/

/-- What the closures must satisfy to be a tree's: the ancestors of an
ancestor are ancestors. -/
def Closed : Prop :=
  ∀ lower upper, upper ∈ tree lower → ∀ scope ∈ tree upper, scope ∈ tree lower

/-- After a step a principal's grants are grants it held before and, at most,
the one grant the step gave it. -/
theorem grants_after {s : State} {e : Event} {principal : Nat} {grant : Grant}
    (held : grant ∈ grantsOf (apply s e) principal) :
    grant ∈ grantsOf s principal ∨ ∃ actor, e = .set actor principal grant.1 grant.2 := by
  cases e with
  | set actor target scope role =>
    simp only [apply, grantsOf, List.filter_append, List.map_append, List.mem_append, List.mem_map,
      List.mem_filter, decide_eq_true_eq] at held
    rcases held with ⟨m, ⟨old, mine⟩, rfl⟩ | ⟨m, ⟨new, mine⟩, rfl⟩
    · exact .inl (by
        simp only [grantsOf, List.mem_map, List.mem_filter, decide_eq_true_eq]
        exact ⟨m, ⟨(List.mem_filter.mp old).1, mine⟩, rfl⟩)
    · simp only [List.mem_singleton] at new
      subst new
      exact .inr ⟨actor, by rw [← mine]⟩
  | remove actor target scope =>
    simp only [apply, grantsOf, List.mem_map, List.mem_filter, decide_eq_true_eq] at held
    obtain ⟨m, ⟨old, mine⟩, rfl⟩ := held
    exact .inl (by
      simp only [grantsOf, List.mem_map, List.mem_filter, decide_eq_true_eq]
      exact ⟨m, ⟨(List.mem_filter.mp old).1, mine⟩, rfl⟩)

variable {tree}

/-- Whatever a principal may do after a step, it could do before, or the
actor of the step could: a membership write moves authority and never creates
it. -/
theorem step_no_new_authority (closed : Closed tree) {s : State} {e : Event}
    (allowed : Allowed tree s e) {principal : Nat} {permission : Permission} {target : Scope}
    (after : allow (grantsOf (apply s e) principal) permission (ctxOf tree target) = true) :
    allow (grantsOf s principal) permission (ctxOf tree target) = true ∨
      allow (grantsOf s e.actor) permission (ctxOf tree target) = true := by
  obtain ⟨grant, held, covered, conferred⟩ := allow_iff.mp after
  rcases grants_after held with old | ⟨actor, rfl⟩
  · exact .inl (allow_iff.mpr ⟨grant, old, covered, conferred⟩)
  · refine .inr (allow_inherits (upper := ctxOf tree grant.1) ?_ (mayManage_contained allowed conferred))
    exact closed target grant.1 covered

/-- No run of steps taken by a set of actors gives any of them a permission
none of them had: colluding actors cannot pass authority around until it
grows. -/
theorem coalition_never_gains (closed : Closed tree) {actors : Nat → Prop} {s t : State}
    (run : Star (StepIn tree actors) s t) {permission : Permission} {target : Scope}
    (after : ∃ member, actors member ∧
      allow (grantsOf t member) permission (ctxOf tree target) = true) :
    ∃ member, actors member ∧ allow (grantsOf s member) permission (ctxOf tree target) = true := by
  induction run with
  | refl => exact after
  | tail _ step ih =>
    obtain ⟨e, inside, allowed, rfl⟩ := step
    obtain ⟨member, belongs, holds⟩ := after
    rcases step_no_new_authority closed allowed holds with own | lent
    · exact ih ⟨member, belongs, own⟩
    · exact ih ⟨e.actor, inside, lent⟩

/-- A run of steps by one actor is a run of steps by the set holding only that
actor. -/
theorem stepBy_run {actor : Nat} {s t : State} (run : Star (StepBy tree actor) s t) :
    Star (StepIn tree (· = actor)) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, mine, allowed, rfl⟩ := step
    exact .tail ih ⟨e, mine, allowed, rfl⟩

/-- No sequence of membership steps taken by one actor gives that actor a
permission it did not start with, on any target. This holds for every actor,
with or without IAM administration: an owner who rearranges memberships ends
with what it began with. -/
theorem actor_never_gains (closed : Closed tree) {actor : Nat} {s t : State}
    (run : Star (StepBy tree actor) s t) {permission : Permission} {target : Scope}
    (after : allow (grantsOf t actor) permission (ctxOf tree target) = true) :
    allow (grantsOf s actor) permission (ctxOf tree target) = true := by
  obtain ⟨member, rfl, before⟩ :=
    coalition_never_gains closed (stepBy_run run) ⟨actor, rfl, after⟩
  exact before

/-- A run of steps is a run of steps by the set of all actors. -/
theorem step_run {s t : State} (run : Star (Step tree) s t) :
    Star (StepIn tree fun _ => True) s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact .tail ih ⟨e, trivial, allowed, rfl⟩

/-- In any run of membership steps, by any actors in any order, a permission
that some principal holds on a target at the end was held by some principal on
that target at the start. Authority enters only by a step outside this
protocol: creating an organization with its founder, or bootstrap. -/
theorem authority_never_appears (closed : Closed tree) {s t : State} (run : Star (Step tree) s t)
    {permission : Permission} {target : Scope} {principal : Nat}
    (after : allow (grantsOf t principal) permission (ctxOf tree target) = true) :
    ∃ holder, allow (grantsOf s holder) permission (ctxOf tree target) = true := by
  obtain ⟨holder, _, before⟩ :=
    coalition_never_gains closed (step_run run) ⟨principal, trivial, after⟩
  exact ⟨holder, before⟩

/-- No sequence of steps taken by one actor raises that actor's rank at any
scope: an actor cannot promote itself, directly or through a scope beneath. -/
theorem actor_rank_never_rises (closed : Closed tree) {actor : Nat} {s t : State}
    (run : Star (StepBy tree actor) s t) {rank : Nat} {target : Scope}
    (after : holdsRank (grantsOf t actor) (ctxOf tree target) rank = true) :
    holdsRank (grantsOf s actor) (ctxOf tree target) rank = true := by
  induction run with
  | refl => exact after
  | tail _ step ih =>
    obtain ⟨e, mine, allowed, rfl⟩ := step
    refine ih ?_
    simp only [holdsRank, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, Context.covers,
      List.contains_iff_mem] at after ⊢
    obtain ⟨grant, held, covered, ranked⟩ := after
    rcases grants_after held with old | ⟨other, rfl⟩
    · exact ⟨grant, old, covered, ranked⟩
    · obtain ⟨above, mem, within, higher⟩ := mayManage_desired_rank allowed
      rw [← mine]
      exact ⟨above, mem, closed target grant.1 covered above.1 within, Nat.le_trans ranked higher⟩

/-! ## Why rank alone is not a ceiling -/

/-- The rank rules alone: the actor manages members and outranks or matches
the roles involved. This is the ceiling without the test on permissions. -/
def rankOnly (actor : List Grant) (ctx : Context) (current desired : Option Role) : Bool :=
  allow actor .membersManage ctx &&
    current.all (fun role => holdsRank actor ctx role.rank) &&
    desired.all (fun role => holdsRank actor ctx role.rank)

/-- Organization 1. -/
def acme : Scope := .resource .org 1

/-- A project inside organization 1. -/
def site : Scope := .resource .project 2

/-- The closures of the example: the project is beneath the organization. -/
def exampleTree (scope : Scope) : List Scope :=
  if scope = site then [site, acme, .instance]
  else if scope = acme then [acme, .instance]
  else [scope]

/-- Principal 7 is an admin of the organization. -/
def adminOnly : State := [⟨7, acme, .admin⟩]

/-- Under the rank rules alone, the admin of an organization makes itself a
maintainer of a project inside it, which rank permits, and from then on may
publish there, which it could not before. The specified rule refuses the
write, because a maintainer publishes and the admin does not. -/
theorem rank_ceiling_escalates :
    rankOnly (grantsOf adminOnly 7) (ctxOf exampleTree site) (current adminOnly 7 site)
        (some .maintainer) = true ∧
      allow (grantsOf adminOnly 7) .publish (ctxOf exampleTree site) = false ∧
      allow (grantsOf (apply adminOnly (.set 7 7 site .maintainer)) 7) .publish
        (ctxOf exampleTree site) = true ∧
      (run exampleTree adminOnly [.set 7 7 site .maintainer]).1 = [some .exceedsAuthority] := by
  decide

end Hub.Iam.Ceiling
