import Hub.Iam.JoinedCoupling
import Hub.Iam.IdentityMemberships

/-!
# The owner machine's memberships are the gate's

`Hub.Iam.Owners` holds, for each organization, its phase and its direct
members, and guards every write with the organization's guard version so
that the last human owner is never removed. `Hub.Iam.Gate`, inside the
identity machine, holds the membership table every admission reads. They are
one table in the database. This module proves the model's two copies equal
in every reachable joint state (`owners_agree`):

* an organization has a row in the owner machine exactly when it has a status
  in the gate's state, and the phases correspond (`phase_agrees`,
  `org_has_row`);
* a principal is a member of an organization in the owner machine, as a user
  or as a service account and with a role, exactly when the gate has a
  membership for it at the organization's scope with that role, and the
  identity machine classes the principal the same way (`member_iff`).

So the guard version the owner machine compares protects exactly the rows
the gate reads, and "every organization has a human owner" is one statement
about one table.

## Why it holds

`Hub.Iam.Joined.ownersRule` makes the owner machine take exactly the step
each identity step owes it (`Hub.Iam.Joined.owed`) and no other. The proof is
the list of those pairs: for each, the gate's write and the owner machine's
write are the same edit of the same list.

It rests on two facts about the identity machine alone. Memberships are
*anchored* (`Hub.Iam.Identity.Anchored`): none is held at a scope without a
row or by a principal that does not exist, so a new organization starts with
its founder only and a recreated principal identifier inherits no membership.
And a scope row for an organization's own scope belongs to that organization,
so purging one organization removes no membership of another.

## What an implementer must do

Keep one membership table. Every statement that writes a membership at an
organization's scope, changes the organization's lifecycle, or deletes a
principal that holds memberships compares and advances the organization's
guard version in the same statement batch as the write the gate will read.

## Theorems

* `view_filter`, `view_without`, `view_others`, `view_append`, `view_humans`:
  how the gate's edits of the membership table appear to one organization.
* `OwnersAgree.initial`, `OwnersAgree.same`, `OwnersAgree.rewrite`,
  `OwnersAgree.grant`: the equality at the start and under each kind of
  edit.
* `orgScope_ne`, `owed_grant`: an organization's scope names it, and what a
  grant at one owes the owner machine.
* `agree_step`: an identity step and the owner step it owes keep the tables
  equal.
* `unguarded_apply`, `mapping_applied`, `owners_cases`: what the owner rule
  allows the owner machine to do.
* `OwnersAgree.step`, `identity_anchored`, `owners_agree`: the two tables
  are equal in every reachable joint state.
* `phase_agrees`, `org_has_row`, `member_iff`: the equality, read row by row.
* `owner_is_gate_owner`: the human owner the owner machine guarantees is an
  owner membership the gate reads.
-/

namespace Hub.Iam.Joined

variable {tm : Timing}

open Identity (orgScope)

/-! ## One organization's part of the gate's membership table -/

/-- The gate's memberships at one organization's scope, as the owner machine
writes them: the principal, whether it is a user, and its role. -/
def view (human : Nat → Bool) (memberships : List Gate.Membership) (org : Nat) :
    List Owners.Member :=
  (memberships.filter fun m => decide (m.scope = orgScope org)).map fun m =>
    ⟨m.principal, human m.principal, m.role⟩

/-- The owner machine's phase for a status of the gate's. -/
def phaseOf : Gate.OrgStatus → Owners.Phase
  | .active => .active
  | .deleted _ => .deleted

/-- The owner machine's organizations are the gate's: each row has the
gate's status for its organization and exactly the gate's memberships at its
scope, and every organization the gate knows has a row. -/
structure OwnersAgree (core : Gate.State) (human : Nat → Bool) (o : Owners.State) : Prop where
  /-- Each row's phase and members are the gate's. -/
  rows : ∀ row ∈ o.orgs,
    (core.orgs row.id).map phaseOf = some row.phase ∧ row.members = view human core.memberships row.id
  /-- Every organization of the gate has a row. -/
  every : ∀ org, core.orgs org ≠ none → ∃ row ∈ o.orgs, row.id = org

/-- Two organizations have different scopes. -/
theorem orgScope_ne {a b : Nat} (differ : a ≠ b) : orgScope a ≠ orgScope b := by
  simp [Identity.orgScope, differ]

/-- Removing memberships that are not at an organization's scope does not
change that organization's members. -/
theorem view_filter (human : Nat → Bool) {keep : Gate.Membership → Bool}
    {memberships : List Gate.Membership} {org : Nat}
    (kept : ∀ m ∈ memberships, m.scope = orgScope org → keep m = true) :
    view human (memberships.filter keep) org = view human memberships org := by
  simp only [view, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro m mem
  by_cases here : m.scope = orgScope org
  · simp [here, kept m mem here]
  · simp [here]

/-- Removing a principal's memberships from the gate's table removes it from
the organization's members. -/
theorem view_without (human : Nat → Bool) (principal : Nat) (memberships : List Gate.Membership)
    (org : Nat) :
    Owners.without (human principal) principal (view human memberships org) =
      view human (memberships.filter fun m => decide (m.principal ≠ principal)) org := by
  simp only [view, Owners.without, List.filter_map, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro m _
  by_cases here : m.scope = orgScope org <;> by_cases named : m.principal = principal <;>
    simp [Function.comp, Owners.Member.isOf, here, named]

/-- Removing a principal's membership at the organization's own scope removes
it from the organization's members. -/
theorem view_others (human : Nat → Bool) (principal : Nat) (memberships : List Gate.Membership)
    (org : Nat) :
    view human (Gate.others principal (orgScope org) memberships) org =
      Owners.without (human principal) principal (view human memberships org) := by
  rw [view_without]
  simp only [view, Gate.others, List.filter_filter]
  congr 1
  apply List.filter_congr
  intro m _
  by_cases here : m.scope = orgScope org <;> simp [here]

/-- The members among two lists of memberships. -/
theorem view_append (human : Nat → Bool) (a b : List Gate.Membership) (org : Nat) :
    view human (a ++ b) org = view human a org ++ view human b org := by
  simp [view]

/-- The members do not depend on how principals that hold nothing are
classed. -/
theorem view_humans {human human' : Nat → Bool} {memberships : List Gate.Membership}
    (same : ∀ m ∈ memberships, human' m.principal = human m.principal) (org : Nat) :
    view human' memberships org = view human memberships org := by
  simp only [view]
  apply List.map_congr_left
  intro m mem
  rw [same m (List.mem_filter.mp mem).1]

/-! ## Each pair of writes is one edit -/

/-- A new instance has no organizations. -/
theorem OwnersAgree.initial :
    OwnersAgree Identity.State.initial.core Identity.State.initial.human Owners.State.initial :=
  ⟨by simp [Owners.State.initial], by simp [Identity.State.initial, Gate.State.initial]⟩

/-- A transaction that changes neither the memberships, nor the
organizations, nor how any member is classed keeps the agreement. -/
theorem OwnersAgree.same {core core' : Gate.State} {human human' : Nat → Bool} {o : Owners.State}
    (agree : OwnersAgree core human o) (memberships : core'.memberships = core.memberships)
    (orgs : core'.orgs = core.orgs)
    (humans : ∀ m ∈ core.memberships, human' m.principal = human m.principal) :
    OwnersAgree core' human' o := by
  refine ⟨fun row mem => ?_, fun org exists_ => agree.every org (orgs ▸ exists_)⟩
  rw [orgs, memberships, view_humans humans]
  exact agree.rows row mem

/-- A rewrite of the owner machine's rows keeps the agreement when each row,
rewritten or not, has the gate's new status and members. -/
theorem OwnersAgree.rewrite {core core' : Gate.State} {human human' : Nat → Bool}
    {o : Owners.State} (agree : OwnersAgree core human o) {hit : Owners.Org → Bool}
    {change : Owners.Org → Owners.Phase × List Owners.Member}
    (each : ∀ old ∈ o.orgs,
      (core'.orgs old.id).map phaseOf = some (if hit old then (change old).1 else old.phase) ∧
        (if hit old then (change old).2 else old.members) =
          view human' core'.memberships old.id)
    (exists_ : ∀ org, core'.orgs org ≠ none → core.orgs org ≠ none) :
    OwnersAgree core' human' (o.rewrite hit change) := by
  refine ⟨fun row mem => ?_, fun org known => ?_⟩
  · simp only [Owners.State.rewrite, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    have := each old held
    by_cases selected : hit old = true
    · simpa [selected] using this
    · simpa [selected] using this
  · obtain ⟨old, held, named⟩ := agree.every org (exists_ org known)
    refine ⟨_, List.mem_map_of_mem (f := fun row =>
      if hit row then ⟨row.id, (change row).1, o.stamp + 1, (change row).2⟩ else row) held, ?_⟩
    by_cases selected : hit old = true <;> simpa [selected] using named

/-- The owner machine's step owed by giving a principal a role at a scope. -/
def owedGrant (human : Nat → Bool) (principal : Nat) (scope : Scope) (role : Role) :
    Option Owners.Event :=
  match scope with
  | .resource .org org => some (.setRole org principal (human principal) role 0)
  | _ => none

/-- Giving a principal a role: the gate replaces its membership at the scope,
and the owner machine, when the scope is an organization's, replaces its
member. -/
theorem OwnersAgree.grant {core core' : Gate.State} {human : Nat → Bool} {o : Owners.State}
    (agree : OwnersAgree core human o) (principal incarnation : Nat) (scope : Scope) (role : Role)
    (memberships : core'.memberships =
      Gate.others principal scope core.memberships ++ [⟨principal, incarnation, scope, role⟩])
    (orgs : core'.orgs = core.orgs) :
    OwnersAgree core' human (partApply Owners.apply o (owedGrant human principal scope role)) := by
  have elsewhere : ∀ org, scope ≠ orgScope org →
      view human core'.memberships org = view human core.memberships org := by
    intro org differs
    have dropped : view human [⟨principal, incarnation, scope, role⟩] org = [] := by
      simp [view, differs]
    rw [memberships, view_append, dropped, List.append_nil]
    exact view_filter human fun m _ here => by simp [here, Ne.symm differs]
  have plain : (∀ org, scope ≠ orgScope org) → OwnersAgree core' human o := by
    intro never
    refine ⟨fun row mem => ?_, fun org known => agree.every org (orgs ▸ known)⟩
    rw [orgs, elsewhere row.id (never row.id)]
    exact agree.rows row mem
  cases scope with
  | «instance» => exact plain fun org => by simp [Identity.orgScope]
  | resource kind id =>
    cases kind with
    | org =>
      refine agree.rewrite (fun old held => ?_) fun org known => orgs ▸ known
      obtain ⟨phase, members⟩ := agree.rows old held
      by_cases here : old.id = id
      · subst here
        have written : core'.memberships =
            Gate.others principal (orgScope old.id) core.memberships ++
              [⟨principal, incarnation, orgScope old.id, role⟩] := memberships
        refine ⟨by simpa [orgs] using phase, ?_⟩
        simp only [decide_true, ite_true]
        rw [written, view_append, view_others, ← members]
        simp [view, Owners.assign]
      · refine ⟨by simpa [here, orgs] using phase, ?_⟩
        simp only [here, decide_false, Bool.false_eq_true, ite_false]
        rw [elsewhere old.id fun same => here (by simpa [Identity.orgScope] using same.symm)]
        exact members
    | project => exact plain fun org => by simp [Identity.orgScope]
    | registry => exact plain fun org => by simp [Identity.orgScope]
    | cache => exact plain fun org => by simp [Identity.orgScope]

/-- The step owed by a grant, as `owed` computes it. -/
theorem owed_grant (s : Identity.State) (principal : Nat) (scope : Scope) (role : Role) :
    owed s (some (.grant principal scope role)) = owedGrant s.human principal scope role := by
  cases scope with
  | «instance» => rfl
  | resource kind id => cases kind <;> rfl

/-- Every identity step, with the owner machine's step it owes, keeps the two
tables equal. -/
theorem agree_step {s : Identity.State} {o : Owners.State} (inv : Identity.Inv s)
    (anchored : Identity.Anchored s.core) (agree : OwnersAgree s.core s.human o)
    {part : Option Identity.Event} (ok : partAllowed (Identity.Allowed tm s) part) :
    OwnersAgree (partApply (Identity.apply tm) s part).core
      (partApply (Identity.apply tm) s part).human (partApply Owners.apply o (owed s part)) := by
  cases part with
  | none => exact agree
  | some ev =>
    cases ev with
    | createPrincipal id human =>
      refine agree.same rfl rfl fun m mem => ?_
      have live := (anchored m mem).2
      have other : m.principal ≠ id := fun same => by
        simp only [partAllowed, Identity.Allowed] at ok
        rw [same, ok] at live
        contradiction
      simp [partApply, Identity.apply, Identity.humanAfter, other]
    | deletePrincipal id =>
      have step : partApply Owners.apply o (owed s (some (.deletePrincipal id))) =
          o.rewrite (fun row => row.members.any (Owners.Member.isOf (s.human id) id))
            fun row => (row.phase, Owners.without (s.human id) id row.members) := by
        cases classed : s.human id <;> simp [owed, classed, partApply, Owners.apply]
      have memberships : (Identity.apply tm s (.deletePrincipal id)).core.memberships =
          s.core.memberships.filter fun m => decide (m.principal ≠ id) := rfl
      rw [step]
      refine OwnersAgree.rewrite (core' := (Identity.apply tm s (.deletePrincipal id)).core)
        (human' := s.human) agree (fun old held => ?_) fun org known => known
      obtain ⟨phase, members⟩ := agree.rows old held
      refine ⟨by split <;> exact phase, ?_⟩
      have removed : Owners.without (s.human id) id old.members =
          view s.human (s.core.memberships.filter fun m => decide (m.principal ≠ id)) old.id := by
        rw [members, view_without]
      rw [memberships]
      by_cases selected : old.members.any (Owners.Member.isOf (s.human id) id) = true
      · simp only [selected, ite_true]
        exact removed
      · simp only [selected, Bool.false_eq_true, ite_false]
        rw [← removed]
        simp only [Owners.without]
        refine (List.filter_eq_self.mpr fun member within => ?_).symm
        cases is : Owners.Member.isOf (s.human id) id member with
        | false => rfl
        | true => exact absurd (List.any_eq_true.mpr ⟨member, within, is⟩) selected
    | createOrg org founder =>
      obtain ⟨fresh, noRow, _, isHuman⟩ := ok
      change OwnersAgree (Identity.apply tm s (.createOrg org founder)).core s.human _
      have memberships : (Identity.apply tm s (.createOrg org founder)).core.memberships =
          Gate.others founder (orgScope org) s.core.memberships ++
            [⟨founder, (s.core.principals founder).getD 0, orgScope org, .owner⟩] := rfl
      have orgs : (Identity.apply tm s (.createOrg org founder)).core.orgs =
          s.core.orgs.set org .active := rfl
      have empty : view s.human (Gate.others founder (orgScope org) s.core.memberships) org = [] := by
        have none_ := Identity.no_stale_membership anchored noRow
        simp only [view, List.map_eq_nil_iff, List.filter_eq_nil_iff, decide_eq_true_eq]
        exact fun m mem => none_ m (List.mem_filter.mp mem).1
      refine ⟨fun row mem => ?_, fun other known => ?_⟩
      · simp only [owed, partApply, Owners.apply, List.mem_append, List.mem_singleton] at mem
        rw [memberships, orgs, view_append]
        rcases mem with old | new
        · obtain ⟨phase, members⟩ := agree.rows row old
          have differs : row.id ≠ org := fun same => by
            rw [same, fresh] at phase
            contradiction
          have dropped :
              view s.human [⟨founder, (s.core.principals founder).getD 0, orgScope org, .owner⟩]
                row.id = [] := by
            simp [view, orgScope_ne (Ne.symm differs)]
          rw [Map.set_other _ _ differs, dropped, List.append_nil]
          have kept : view s.human (Gate.others founder (orgScope org) s.core.memberships) row.id =
              view s.human s.core.memberships row.id :=
            view_filter s.human fun m _ here => by simp [here, orgScope_ne differs]
          exact ⟨phase, members.trans kept.symm⟩
        · subst new
          simp only [Map.set_same, Option.map_some, phaseOf, true_and]
          rw [empty]
          simp [view, isHuman]
      · simp only [owed, partApply, Owners.apply]
        by_cases here : other = org
        · exact ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), here.symm⟩
        · have before : s.core.orgs other ≠ none := by
            simpa [orgs, Map.set_other _ _ here] using known
          obtain ⟨row, held, named⟩ := agree.every other before
          exact ⟨row, List.mem_append_left _ held, named⟩
    | grant principal scope role =>
      rw [owed_grant]
      exact agree.grant principal _ scope role rfl rfl
    | revoke principal scope =>
      change OwnersAgree (Identity.apply tm s (.revoke principal scope)).core s.human _
      have orgs : (Identity.apply tm s (.revoke principal scope)).core.orgs = s.core.orgs := rfl
      have memberships : (Identity.apply tm s (.revoke principal scope)).core.memberships =
          Gate.others principal scope s.core.memberships := rfl
      have elsewhere : ∀ org, scope ≠ orgScope org →
          view s.human (Gate.others principal scope s.core.memberships) org =
            view s.human s.core.memberships org := fun org differs =>
        view_filter s.human fun m _ here => by simp [here, Ne.symm differs]
      have plain : (∀ org, scope ≠ orgScope org) →
          OwnersAgree (Identity.apply tm s (.revoke principal scope)).core s.human o := by
        intro never
        refine ⟨fun row mem => ?_, fun org known => agree.every org known⟩
        rw [memberships, elsewhere row.id (never row.id)]
        exact agree.rows row mem
      cases scope with
      | «instance» => exact plain fun org => by simp [Identity.orgScope]
      | resource kind id =>
        cases kind with
        | org =>
          refine agree.rewrite (fun old held => ?_) fun org known => known
          obtain ⟨phase, members⟩ := agree.rows old held
          by_cases here : old.id = id
          · subst here
            have written : (Identity.apply tm s (.revoke principal (orgScope old.id))).core.memberships =
                Gate.others principal (orgScope old.id) s.core.memberships := rfl
            refine ⟨by simpa [orgs] using phase, ?_⟩
            simp only [decide_true, ite_true]
            rw [members]
            exact (view_others s.human principal s.core.memberships old.id).symm.trans
              (congrArg (fun ms => view s.human ms old.id) written.symm)
          · refine ⟨by simpa [here, orgs] using phase, ?_⟩
            simp only [here, decide_false, Bool.false_eq_true, ite_false]
            rw [memberships,
              elsewhere old.id fun same => here (by simpa [Identity.orgScope] using same.symm)]
            exact members
        | project => exact plain fun org => by simp [Identity.orgScope]
        | registry => exact plain fun org => by simp [Identity.orgScope]
        | cache => exact plain fun org => by simp [Identity.orgScope]
    | softDeleteOrg org clock =>
      change OwnersAgree (Identity.apply tm s (.softDeleteOrg org clock)).core s.human _
      have orgs : (Identity.apply tm s (.softDeleteOrg org clock)).core.orgs =
          s.core.orgs.set org (.deleted (clock + tm.orgGrace)) := rfl
      have memberships : (Identity.apply tm s (.softDeleteOrg org clock)).core.memberships =
          s.core.memberships := rfl
      refine agree.rewrite (fun old held => ?_) fun other known => ?_
      · obtain ⟨phase, members⟩ := agree.rows old held
        by_cases here : old.id = org
        · exact ⟨by simp [orgs, here, phaseOf], by simpa [here, memberships] using members⟩
        · exact ⟨by simpa [orgs, here, Map.set_other _ _ here] using phase,
            by simpa [here, memberships] using members⟩
      · by_cases here : other = org
        · simp only [partAllowed, Identity.Allowed, Gate.Allowed] at ok
          rw [here, ok]
          simp
        · simpa [orgs, Map.set_other _ _ here] using known
    | restoreOrg org =>
      change OwnersAgree (Identity.apply tm s (.restoreOrg org)).core s.human _
      have orgs : (Identity.apply tm s (.restoreOrg org)).core.orgs = s.core.orgs.set org .active :=
        rfl
      have memberships : (Identity.apply tm s (.restoreOrg org)).core.memberships =
          s.core.memberships := rfl
      refine agree.rewrite (fun old held => ?_) fun other known => ?_
      · obtain ⟨phase, members⟩ := agree.rows old held
        by_cases here : old.id = org
        · exact ⟨by simp [orgs, here, phaseOf], by simpa [here, memberships] using members⟩
        · exact ⟨by simpa [orgs, here, Map.set_other _ _ here] using phase,
            by simpa [here, memberships] using members⟩
      · by_cases here : other = org
        · simp only [partAllowed, Identity.Allowed, Gate.Allowed, Gate.purgeAfter] at ok
          rw [here]
          intro absent
          simp [absent] at ok
        · simpa [orgs, Map.set_other _ _ here] using known
    | purgeOrg org clock =>
      change OwnersAgree (Identity.apply tm s (.purgeOrg org clock)).core s.human _
      have orgs : (Identity.apply tm s (.purgeOrg org clock)).core.orgs = s.core.orgs.erase org := rfl
      have memberships : (Identity.apply tm s (.purgeOrg org clock)).core.memberships =
          s.core.memberships.filter fun m => !(Gate.scopesOf s.core org).contains m.scope := rfl
      refine ⟨fun row mem => ?_, fun other known => ?_⟩
      · simp only [owed, partApply, Owners.apply, List.mem_filter, decide_eq_true_eq] at mem
        obtain ⟨phase, members⟩ := agree.rows row mem.1
        rw [orgs, memberships, Map.erase_other _ mem.2, view_filter s.human fun m _ here => ?_]
        · exact ⟨phase, members⟩
        · simp only [Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not,
            Gate.scopesOf, List.mem_map, List.mem_filter, decide_eq_true_eq]
          rintro ⟨scopeRow, ⟨held, inside⟩, named⟩
          have belongs := inv.rows scopeRow held row.id (named.trans here)
          rw [inside] at belongs
          exact mem.2 (Option.some.inj belongs).symm
      · have differs : other ≠ org := fun same => by
          simp [orgs, same] at known
        have before : s.core.orgs other ≠ none := by
          simpa [orgs, Map.erase_other _ differs] using known
        obtain ⟨row, held, named⟩ := agree.every other before
        refine ⟨row, ?_, named⟩
        simp only [owed, partApply, Owners.apply, List.mem_filter, decide_eq_true_eq]
        exact ⟨held, named ▸ differs⟩
    | consumeArtifact key =>
      simp only [partAllowed, Identity.Allowed, Identity.consumable] at ok
      cases found : Identity.artifactOf s key with
      | none => simp [found] at ok
      | some row =>
        obtain ⟨key_, principal, incarnation, invite⟩ := row
        cases invite with
        | none =>
          have quiet : owed s (some (.consumeArtifact key)) = none := by simp [owed, found]
          rw [quiet]
          refine agree.same ?_ ?_ fun _ _ => rfl
          · simp [partApply, Identity.apply, Identity.coreAfter, Identity.coreEvents, found,
              Identity.applyCore, Gate.apply]
          · simp [partApply, Identity.apply, Identity.coreAfter, Identity.coreEvents, found,
              Identity.applyCore, Gate.apply]
        | some to =>
          obtain ⟨scope, role⟩ := to
          have owes : owed s (some (.consumeArtifact key)) =
              owedGrant s.human principal scope role := by
            cases scope with
            | «instance» => simp [owed, found, owedGrant]
            | resource kind id => cases kind <;> simp [owed, found, owedGrant]
          rw [owes]
          refine agree.grant principal ((s.core.principals principal).getD 0) scope role ?_ ?_
          · simp [partApply, Identity.apply, Identity.coreAfter, Identity.coreEvents, found,
              Identity.applyCore, Gate.apply]
          · simp [partApply, Identity.apply, Identity.coreAfter, Identity.coreEvents, found,
              Identity.applyCore, Gate.apply]
    | _ =>
      show OwnersAgree (Identity.apply tm s _).core (Identity.apply tm s _).human o
      exact agree.same (Identity.plain_same rfl).1 (Identity.plain_same rfl).2.1 fun m _ => by
        rw [(Identity.plain_same rfl).2.2]

/-! ## The joined machine keeps the two tables equal -/

/-- The owner machine's writes do not depend on the guard version a step
names; the version is only compared. -/
theorem unguarded_apply (o : Owners.State) (ev : Owners.Event) :
    Owners.apply o (unguarded ev) = Owners.apply o ev := by
  cases ev <;> rfl

/-- A role mapping that applies is the same write as giving the role. -/
theorem mapping_applied {o : Owners.State} {org user : Nat} {role : Role}
    (applies : mappingApplies o org user role = true) :
    Owners.apply o (.loginMapping org user role) = Owners.apply o (.setRole org user true role 0) := by
  simp only [Owners.apply, Owners.State.setMembers, Owners.State.rewrite]
  congr 1
  apply List.map_congr_left
  intro row mem
  by_cases here : row.id = org
  · have owned := List.all_eq_true.mp applies row mem
    simp only [here, decide_true, Bool.not_true, Bool.false_or] at owned
    simp [here, Owners.mapped, owned]
  · simp [here]

/-- What the owner rule allows: the owner machine takes the step the identity
step owes; or a role mapping that applies, with the grant of that role; or a
role mapping that does not apply, with no identity step. -/
theorem owners_cases {j : State} {e : Event} (rule : ownersRule j e = true) :
    e.owners.map unguarded = owed j.identity e.identity ∨
      (∃ org user role, e.owners = some (.loginMapping org user role) ∧
        mappingApplies j.owners org user role = true ∧
        e.identity = some (.grant user (orgScope org) role) ∧ j.identity.human user = true) ∨
      ∃ org user role, e.owners = some (.loginMapping org user role) ∧
        mappingApplies j.owners org user role = false ∧ e.identity = none := by
  cases part : e.owners with
  | none =>
    simp only [ownersRule, part, decide_eq_true_eq] at rule
    exact .inl rule
  | some ev =>
    cases ev with
    | transfer org source recipient expected => simp [ownersRule, part] at rule
    | loginMapping org user role =>
      simp only [ownersRule, part] at rule
      split at rule
      · next applies =>
        simp only [Bool.and_eq_true, decide_eq_true_eq] at rule
        exact .inr (.inl ⟨org, user, role, rfl, applies, rule.1, rule.2⟩)
      · next skipped =>
        exact .inr (.inr ⟨org, user, role, rfl, by simpa using skipped, of_decide_eq_true rule⟩)
    | _ =>
      simp only [ownersRule, part] at rule
      exact .inl (of_decide_eq_true rule)

/-- Every joint transaction keeps the two tables equal. -/
theorem OwnersAgree.step {j : State} (agree : OwnersAgree j.identity.core j.identity.human j.owners)
    (inv : Identity.Inv j.identity) (anchored : Identity.Anchored j.identity.core)
    (keyed : Owners.Inv j.owners) {e : Event} (allowed : Allowed tm j e) :
    OwnersAgree (apply tm j e).identity.core (apply tm j e).identity.human (apply tm j e).owners := by
  have owes := agree_step (tm := tm) inv anchored agree allowed.identity
  change OwnersAgree (partApply (Identity.apply tm) j.identity e.identity).core
    (partApply (Identity.apply tm) j.identity e.identity).human
    (partApply Owners.apply j.owners e.owners)
  rcases owners_cases allowed.rules.2.2.2.2.2.1 with
    same | ⟨org, user, role, part, applies, grants, isHuman⟩ | ⟨org, user, role, part, skipped, idle⟩
  · rw [← same] at owes
    cases part : e.owners with
    | none => simpa [part] using owes
    | some ev => simpa [part, partApply, unguarded_apply] using owes
  · rw [grants] at owes ⊢
    rw [part]
    simp only [partApply]
    rw [mapping_applied applies]
    have owed_ : owed j.identity (some (.grant user (orgScope org) role)) =
        some (.setRole org user true role 0) := by
      simp [owed, Identity.orgScope, isHuman]
    simpa [owed_, partApply] using owes
  · rw [idle, part]
    simp only [partApply, Owners.apply, Owners.State.setMembers]
    refine agree.rewrite (fun old held => ?_) fun _ known => known
    obtain ⟨phase, members⟩ := agree.rows old held
    refine ⟨by split <;> exact phase, ?_⟩
    by_cases here : old.id = org
    · have fails : Owners.owned (Owners.assign true user role old.members) = false := by
        cases all : mappingApplies j.owners org user role with
        | true => rw [all] at skipped; contradiction
        | false =>
          simp only [mappingApplies, List.all_eq_false, Bool.or_eq_true, Bool.not_eq_true',
            decide_eq_false_iff_not, not_or, Decidable.not_not] at all
          obtain ⟨other, within, named, unowned⟩ := all
          rw [keyed.keyed old held other within (here.trans named.symm)]
          simpa using unowned
      subst here
      simp only [decide_true, ite_true, Owners.mapped, fails, Bool.false_eq_true, ite_false]
      exact members
    · simpa [here] using members

/-- The identity machine's memberships are anchored along every joint run. -/
theorem identity_anchored {j : State} (run : Star (Step tm) State.initial j) :
    Identity.Anchored j.identity.core :=
  (refines_identity.invariant (inv := fun s => Identity.Inv s ∧ Identity.Anchored s.core)
    (fun _ _ held step => ⟨held.1.step step, held.2.step held.1 step⟩) run
    ⟨Identity.Inv.initial, Identity.Anchored.initial⟩).2

/-- The owner machine's organizations and members are the gate's, in every
reachable joint state. -/
theorem owners_agree {j : State} (run : Star (Step tm) State.initial j) :
    OwnersAgree j.identity.core j.identity.human j.owners := by
  induction run with
  | refl => exact OwnersAgree.initial
  | tail earlier step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact ih.step (identity_inv earlier) (identity_anchored earlier) (owners_inv earlier) allowed

/-- An organization's phase in the owner machine is its status at the gate. -/
theorem phase_agrees {j : State} (run : Star (Step tm) State.initial j) {row : Owners.Org}
    (held : row ∈ j.owners.orgs) :
    (row.phase = .active ↔ j.identity.core.orgs row.id = some .active) ∧
      (row.phase = .deleted ↔ ∃ after, j.identity.core.orgs row.id = some (.deleted after)) := by
  have phase := ((owners_agree run).rows row held).1
  cases status : j.identity.core.orgs row.id with
  | none => simp [status] at phase
  | some known =>
    cases known with
    | active =>
      simp only [status, Option.map_some, phaseOf, Option.some.injEq] at phase
      simp [← phase]
    | deleted after =>
      simp only [status, Option.map_some, phaseOf, Option.some.injEq] at phase
      simp [← phase]

/-- Every organization the gate knows has a row in the owner machine. -/
theorem org_has_row {j : State} (run : Star (Step tm) State.initial j) {org : Nat}
    (known : j.identity.core.orgs org ≠ none) : ∃ row ∈ j.owners.orgs, row.id = org :=
  (owners_agree run).every org known

/-- A principal is a member of an organization in the owner machine, as a
user or a service account and with a role, exactly when the gate holds a
membership for it at the organization's scope with that role and the identity
machine classes it the same way. -/
theorem member_iff {j : State} (run : Star (Step tm) State.initial j) {row : Owners.Org}
    (held : row ∈ j.owners.orgs) (principal : Nat) (human : Bool) (role : Role) :
    ⟨principal, human, role⟩ ∈ row.members ↔
      j.identity.human principal = human ∧
        ∃ m ∈ j.identity.core.memberships,
          m.principal = principal ∧ m.scope = orgScope row.id ∧ m.role = role := by
  rw [((owners_agree run).rows row held).2]
  simp only [view, List.mem_map, List.mem_filter, decide_eq_true_eq, Owners.Member.mk.injEq]
  constructor
  · rintro ⟨m, ⟨within, at_⟩, rfl, rfl, rfl⟩
    exact ⟨rfl, m, within, rfl, at_, rfl⟩
  · rintro ⟨rfl, m, within, rfl, at_, rfl⟩
    exact ⟨m, ⟨within, at_⟩, rfl, rfl, rfl⟩

/-- The human owner the owner machine guarantees of every organization is an
owner membership in the table the gate reads. -/
theorem owner_is_gate_owner {j : State} (run : Star (Step tm) State.initial j) {row : Owners.Org}
    (held : row ∈ j.owners.orgs) :
    ∃ m ∈ j.identity.core.memberships, m.scope = orgScope row.id ∧ m.role = .owner ∧
      j.identity.human m.principal = true := by
  have owned := (owners_inv run).hasOwner row held
  simp only [Owners.owned, List.any_eq_true, Owners.Member.isOwner, Bool.and_eq_true,
    decide_eq_true_eq] at owned
  obtain ⟨⟨principal, human, role⟩, within, isHuman, isOwner⟩ := owned
  obtain ⟨classed, m, mem, named, at_, given⟩ := (member_iff run held principal human role).mp within
  simp only at isHuman isOwner
  exact ⟨m, mem, at_, given.trans isOwner, by rw [named, classed, isHuman]⟩

end Hub.Iam.Joined
