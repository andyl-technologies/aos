import Hub.Iam.IdentityCore

/-!
# The identity machine: the joint invariant

`Hub.Iam.Identity` defines one machine over every identity table. This module
proves what holds of every state it can reach, and in particular that
last-owner protection and the gate's soundness hold together, of one
membership table.

## How the proof is organized

**The core is the gate's machine.** `Hub.Iam.IdentityCore` shows that the core
of every reachable identity state is a reachable state of the machine of
`Hub.Iam.Gate` and `Hub.Iam.Reparent`, that credential identifiers stay
within the counter, and that an organization's scope row belongs to that
organization. Its invariants carry over here (`core_invariants`).

**Every organization keeps a live human owner.** `Owned` says that at the
scope of every organization that exists, active or soft-deleted, some
membership has the owner role, belongs to a user, and was recorded for that
user's current incarnation. Transactions that write no membership and no
principal cannot disturb it (`owned_quiet`). The seven that do are checked
one by one (`Owned.step`): creating a principal cannot touch an existing
owner; creating an organization installs its founder; a grant, a revocation,
an accepted invitation, and a principal deletion are each refused by `keeps`
when they would remove the last owner; a purge removes only the purged
organization's rows, which needs `OrgRows`, the fact that the row of an
organization's scope belongs to that organization.

The statement is stronger than `Hub.Iam.Owners.every_org_owned` in one
respect: the owner's membership is for the user's *current* incarnation, so
an owner row left behind by a deleted user does not count.

## Theorems

* `calm_applyCore`, `calm_fold`, `revoking_calm`, `coreEvents_calm`,
  `quiet_still`: a transaction that is not a membership write leaves
  memberships, principals, and the set of organizations alone.
* `ownerAt_iff`: what a live human owner is.
* `keeps_owner`, `owned_grant`, `owned_revoke`, `owned_quiet`, `Owned.step`:
  every transaction keeps every organization owned.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `every_org_owned`: every organization that exists has a live human owner.
* `owned_and_sound`: last-owner protection and the gate's soundness hold
  together.
* `core_invariants`: the gate's invariant and the closed scope table hold of
  the core.
-/

namespace Hub.Iam.Identity

open Hub.Iam.Gate (Membership Token ScopeRow)

variable {tm : Timing}

/-! ## Steps that write no membership -/

/-- The core steps that write no membership, no principal, and create no
organization. -/
def Calm : CoreEvent → Bool
  | .move _ _ => true
  | .gate (.issueToken _ _ _ _) | .gate (.revokeToken _) | .gate (.pruneToken _)
  | .gate (.addScope _ _) | .gate (.softDeleteOrg _ _) | .gate (.restoreOrg _) => true
  | _ => false

/-- What a calm core step leaves alone: the memberships, the principals, and
which organizations exist. -/
structure Still (before after : Gate.State) : Prop where
  /-- The memberships are unchanged. -/
  memberships : after.memberships = before.memberships
  /-- The principals are unchanged. -/
  principals : after.principals = before.principals
  /-- No organization exists that did not exist before. -/
  orgs : ∀ org, after.orgs org ≠ none → before.orgs org ≠ none

/-- A calm, allowed core step leaves memberships, principals, and the set of
organizations alone. -/
theorem calm_applyCore {core : Gate.State} {ce : CoreEvent} (calm : Calm ce = true)
    (allowed : CoreAllowed core ce) : Still core (applyCore tm core ce) := by
  cases ce with
  | move scope parent =>
    obtain ⟨principals, _, memberships, _, orgs⟩ := Reparent.move_fields core scope parent
    exact ⟨memberships, principals, fun org held => by simpa [applyCore, orgs] using held⟩
  | gate g =>
    cases g with
    | issueToken id owner scope perms => exact ⟨rfl, rfl, fun _ held => held⟩
    | revokeToken id => exact ⟨rfl, rfl, fun _ held => held⟩
    | pruneToken id => exact ⟨rfl, rfl, fun _ held => held⟩
    | addScope scope parent =>
      simp only [applyCore, Gate.apply]
      split <;> exact ⟨rfl, rfl, fun _ held => held⟩
    | softDeleteOrg org clock =>
      refine ⟨rfl, rfl, fun other held => ?_⟩
      by_cases same : other = org
      · have active : core.orgs org = some .active := allowed
        simp [same, active]
      · simpa [applyCore, Gate.apply, Map.set_other _ _ same] using held
    | restoreOrg org =>
      refine ⟨rfl, rfl, fun other held => ?_⟩
      by_cases same : other = org
      · have deleted : (Gate.purgeAfter core org).isSome = true := allowed
        intro absent
        simp [Gate.purgeAfter, ← same, absent] at deleted
      · simpa [applyCore, Gate.apply, Map.set_other _ _ same] using held
    | createPrincipal id => simp [Calm] at calm
    | deletePrincipal id => simp [Calm] at calm
    | grant principal scope role => simp [Calm] at calm
    | revoke principal scope => simp [Calm] at calm
    | createOrg org scope => simp [Calm] at calm
    | purgeOrg org clock => simp [Calm] at calm

/-- A chain of calm core steps leaves memberships, principals, and the set of
organizations alone. -/
theorem calm_fold {core : Gate.State} {events : List CoreEvent}
    (calm : ∀ ce ∈ events, Calm ce = true) (chain : Chain tm core events) :
    Still core (events.foldl (applyCore tm) core) := by
  induction events generalizing core with
  | nil => exact ⟨rfl, rfl, fun _ held => held⟩
  | cons first rest ih =>
    obtain ⟨allowed, later⟩ := chain
    have one := calm_applyCore (tm := tm) (calm first List.mem_cons_self) allowed
    have more := ih (fun ce mem => calm ce (List.mem_cons_of_mem _ mem)) later
    exact ⟨more.memberships.trans one.memberships, more.principals.trans one.principals,
      fun org held => one.orgs org (more.orgs org held)⟩

/-- The transactions that write a membership or a principal, or create or
purge an organization. -/
def writes : Event → Bool
  | .createPrincipal _ _ | .deletePrincipal _ | .createOrg _ _ | .grant _ _ _ | .revoke _ _
  | .purgeOrg _ _ | .consumeArtifact _ => true
  | _ => false

/-- The core steps that revoke a credential are calm. -/
theorem revoking_calm (s : State) (token : Nat) : ∀ ce ∈ revoking s token, Calm ce = true := by
  intro ce mem
  unfold revoking at mem
  split at mem
  · simp only [List.mem_singleton] at mem
    subst mem
    rfl
  · simp at mem

/-- Every core step of a transaction that is not a membership write is calm. -/
theorem coreEvents_calm {s : State} {e : Event} (quiet : writes e = false) :
    ∀ ce ∈ coreEvents s e, Calm ce = true := by
  intro ce mem
  cases e with
  | revokeFamily family =>
    simp only [coreEvents] at mem
    split at mem
    · exact revoking_calm s _ ce mem
    · simp at mem
  | logout session =>
    simp only [coreEvents] at mem
    split at mem
    · exact revoking_calm s _ ce mem
    · simp at mem
  | deliverDevice code scope perms =>
    simp only [coreEvents] at mem
    split at mem
    · simp only [List.mem_singleton] at mem
      subst mem
      rfl
    · simp at mem
  | softDeleteOrg org clock =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | restoreOrg org =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | addScope scope parent =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | moveScope scope parent =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | issueToken minter owner scope perms =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | revokeToken id =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | pruneToken id =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | login user =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    rfl
  | startFamily token => simp [coreEvents] at mem
  | pruneFamily family => simp [coreEvents] at mem
  | startDevice => simp [coreEvents] at mem
  | approveDevice code approver => simp [coreEvents] at mem
  | cancelDevice code => simp [coreEvents] at mem
  | issueArtifact principal invite => simp [coreEvents] at mem
  | dropArtifact key => simp [coreEvents] at mem
  | createPrincipal id human => simp [writes] at quiet
  | deletePrincipal id => simp [writes] at quiet
  | createOrg org founder => simp [writes] at quiet
  | grant principal scope role => simp [writes] at quiet
  | revoke principal scope => simp [writes] at quiet
  | purgeOrg org clock => simp [writes] at quiet
  | consumeArtifact key => simp [writes] at quiet

/-- A transaction that is not a membership write leaves memberships,
principals, and the set of organizations alone. -/
theorem quiet_still {s : State} {e : Event} (issued : TokensIssued s) (allowed : Allowed tm s e)
    (quiet : writes e = false) : Still s.core (coreAfter tm s e) :=
  calm_fold (coreEvents_calm quiet) (core_chain issued allowed)

/-! ## Every organization keeps a human owner -/

/-- A scope has a live human owner exactly when some membership there has the
owner role, is held by a user, and was recorded for that user's current
incarnation. -/
theorem ownerAt_iff {human : Nat → Bool} {core : Gate.State} {scope : Scope} :
    ownerAt human core scope = true ↔
      ∃ m ∈ core.memberships, m.scope = scope ∧ m.role = .owner ∧ human m.principal = true ∧
        core.principals m.principal = some m.incarnation := by
  simp [ownerAt, and_assoc]

/-- Every organization that exists, active or soft-deleted, has a live human
owner at its scope. -/
def Owned (s : State) : Prop :=
  ∀ org, s.core.orgs org ≠ none → ownerAt s.human s.core (orgScope org) = true

/-- A write that passed the owner check leaves an owned organization owned. -/
theorem keeps_owner {human : Nat → Bool} {before after : Gate.State} {org : Nat}
    (kept : keeps human before after (orgScope org) = true)
    (had : ownerAt human before (orgScope org) = true) :
    ownerAt human after (orgScope org) = true := by
  have organization : isOrg (orgScope org) = true := rfl
  simp only [keeps, organization, had, Bool.not_true, Bool.false_or] at kept
  exact kept

/-- A grant that passed the owner check keeps every organization owned. -/
theorem owned_grant {human : Nat → Bool} {core : Gate.State} {principal : Nat} {scope : Scope}
    {role : Role}
    (owned : ∀ org, core.orgs org ≠ none → ownerAt human core (orgScope org) = true)
    (kept : keeps human core (Gate.apply tm core (.grant principal scope role)) scope = true)
    (org : Nat) (exists_ : core.orgs org ≠ none) :
    ownerAt human (Gate.apply tm core (.grant principal scope role)) (orgScope org) = true := by
  have had := owned org exists_
  by_cases here : orgScope org = scope
  · subst here
    exact keeps_owner kept had
  · obtain ⟨m, mem, at_, role_, user, live⟩ := ownerAt_iff.mp had
    refine ownerAt_iff.mpr ⟨m, ?_, at_, role_, user, live⟩
    simp only [Gate.apply, Gate.others, List.mem_append]
    exact .inl (List.mem_filter.mpr ⟨mem, by simp [at_, here]⟩)

/-- A revocation that passed the owner check keeps every organization owned. -/
theorem owned_revoke {human : Nat → Bool} {core : Gate.State} {principal : Nat} {scope : Scope}
    (owned : ∀ org, core.orgs org ≠ none → ownerAt human core (orgScope org) = true)
    (kept : keeps human core (Gate.apply tm core (.revoke principal scope)) scope = true)
    (org : Nat) (exists_ : core.orgs org ≠ none) :
    ownerAt human (Gate.apply tm core (.revoke principal scope)) (orgScope org) = true := by
  have had := owned org exists_
  by_cases here : orgScope org = scope
  · subst here
    exact keeps_owner kept had
  · obtain ⟨m, mem, at_, role_, user, live⟩ := ownerAt_iff.mp had
    refine ownerAt_iff.mpr ⟨m, ?_, at_, role_, user, live⟩
    simp only [Gate.apply, Gate.others]
    exact List.mem_filter.mpr ⟨mem, by simp [at_, here]⟩

/-- A transaction that is not a membership write keeps every organization
owned. -/
theorem owned_quiet {s : State} {e : Event} (owned : Owned s) (issued : TokensIssued s)
    (allowed : Allowed tm s e) (quiet : writes e = false) : Owned (apply tm s e) := by
  have still := quiet_still issued allowed quiet
  have human : humanAfter s e = s.human := by
    cases e <;> first | rfl | simp [writes] at quiet
  intro org exists_
  obtain ⟨m, mem, at_, role, user, live⟩ := ownerAt_iff.mp (owned org (still.orgs org exists_))
  show ownerAt (humanAfter s e) (coreAfter tm s e) (orgScope org) = true
  rw [human]
  exact ownerAt_iff.mpr ⟨m, by rw [still.memberships]; exact mem, at_, role, user,
    by rw [still.principals]; exact live⟩

/-- Every allowed transaction keeps every organization owned. -/
theorem Owned.step {s : State} {e : Event} (owned : Owned s) (issued : TokensIssued s)
    (rows : OrgRows s.core) (allowed : Allowed tm s e) : Owned (apply tm s e) := by
  cases e with
  | createPrincipal id human =>
    intro org exists_
    obtain ⟨m, mem, at_, role, user, live⟩ := ownerAt_iff.mp (owned org exists_)
    have free : s.core.principals id = none := allowed
    have other : m.principal ≠ id := by
      intro same
      rw [same, free] at live
      cases live
    refine ownerAt_iff.mpr ⟨m, mem, at_, role, ?_, ?_⟩
    · simp [apply, humanAfter, other, user]
    · simp [apply, coreAfter, coreEvents, applyCore, Gate.apply, Map.set_other _ _ other, live]
  | deletePrincipal id =>
    intro org exists_
    have had := owned org exists_
    obtain ⟨m, mem, at_, role, user, live⟩ := ownerAt_iff.mp had
    by_cases same : m.principal = id
    · have kept := allowed.2 m mem same
      rw [at_] at kept
      exact keeps_owner kept had
    · refine ownerAt_iff.mpr ⟨m, ?_, at_, role, user, ?_⟩
      · simp only [apply, coreAfter, coreEvents, List.foldl, applyCore, Gate.apply]
        exact List.mem_filter.mpr ⟨mem, by simpa using same⟩
      · simp [apply, coreAfter, coreEvents, applyCore, Gate.apply, Map.erase_other _ same, live]
  | createOrg org founder =>
    intro other exists_
    by_cases same : other = org
    · subst same
      obtain ⟨_, _, live, user⟩ := allowed
      cases current : s.core.principals founder with
      | none => simp [current] at live
      | some incarnation =>
        refine ownerAt_iff.mpr ⟨⟨founder, incarnation, orgScope other, .owner⟩, ?_, rfl, rfl,
          user, current⟩
        simp [apply, coreAfter, coreEvents, applyCore, Gate.apply, current]
    · have before : s.core.orgs other ≠ none := by
        simpa [apply, coreAfter, coreEvents, applyCore, Gate.apply, Map.set_other _ _ same]
          using exists_
      obtain ⟨m, mem, at_, role, user, live⟩ := ownerAt_iff.mp (owned other before)
      refine ownerAt_iff.mpr ⟨m, ?_, at_, role, user, live⟩
      simp only [apply, coreAfter, coreEvents, List.foldl, applyCore, Gate.apply, Gate.others,
        List.mem_append]
      exact .inl (List.mem_filter.mpr ⟨mem, by simp [at_, orgScope, same]⟩)
  | grant principal scope role => exact owned_grant (tm := tm) owned allowed.2.2
  | revoke principal scope => exact owned_revoke (tm := tm) owned allowed.2
  | purgeOrg org clock =>
    intro other exists_
    have differs : other ≠ org := by
      intro same
      simp [apply, coreAfter, coreEvents, applyCore, Gate.apply, same] at exists_
    have before : s.core.orgs other ≠ none := by
      simpa [apply, coreAfter, coreEvents, applyCore, Gate.apply, Map.erase_other _ differs]
        using exists_
    obtain ⟨m, mem, at_, role, user, live⟩ := ownerAt_iff.mp (owned other before)
    have absent : m.scope ∉ Gate.scopesOf s.core org := by
      intro within
      simp only [Gate.scopesOf, List.mem_map, List.mem_filter, decide_eq_true_eq] at within
      obtain ⟨row, ⟨rowMem, inOrg⟩, named⟩ := within
      have belongs := rows row rowMem other (named.trans at_)
      rw [inOrg] at belongs
      exact differs (Option.some.inj belongs).symm
    refine ownerAt_iff.mpr ⟨m, ?_, at_, role, user, live⟩
    simp only [apply, coreAfter, coreEvents, List.foldl, applyCore, Gate.apply]
    exact List.mem_filter.mpr ⟨mem, by simp [absent]⟩
  | consumeArtifact key =>
    simp only [Allowed, consumable] at allowed
    cases found : artifactOf s key with
    | none => simp [found] at allowed
    | some row =>
      simp only [found, Bool.and_eq_true, decide_eq_true_eq] at allowed
      cases link : row.invite with
      | none =>
        have shape : coreAfter tm s (.consumeArtifact key) =
            Gate.apply tm s.core
              (.issueToken (s.issued + 1) row.principal .instance Permission.all) := by
          simp [coreAfter, coreEvents, found, link, applyCore]
        intro org exists_
        show ownerAt s.human (coreAfter tm s (.consumeArtifact key)) (orgScope org) = true
        have before : s.core.orgs org ≠ none := by
          have held : (coreAfter tm s (.consumeArtifact key)).orgs org ≠ none := exists_
          rw [shape] at held
          exact held
        rw [shape]
        exact owned org before
      | some to =>
        obtain ⟨scope, role⟩ := to
        have shape : coreAfter tm s (.consumeArtifact key) =
            Gate.apply tm s.core (.grant row.principal scope role) := by
          simp [coreAfter, coreEvents, found, link, applyCore]
        simp only [link, Bool.and_eq_true] at allowed
        have kept := allowed.2.2
        rw [shape] at kept
        intro org exists_
        show ownerAt s.human (coreAfter tm s (.consumeArtifact key)) (orgScope org) = true
        have before : s.core.orgs org ≠ none := by
          have held : (coreAfter tm s (.consumeArtifact key)).orgs org ≠ none := exists_
          rw [shape] at held
          exact held
        rw [shape]
        exact owned_grant owned kept org before
  | softDeleteOrg org clock => exact owned_quiet owned issued allowed rfl
  | restoreOrg org => exact owned_quiet owned issued allowed rfl
  | addScope scope parent => exact owned_quiet owned issued allowed rfl
  | moveScope scope parent => exact owned_quiet owned issued allowed rfl
  | issueToken minter owner scope perms => exact owned_quiet owned issued allowed rfl
  | revokeToken id => exact owned_quiet owned issued allowed rfl
  | pruneToken id => exact owned_quiet owned issued allowed rfl
  | startFamily token => exact owned_quiet owned issued allowed rfl
  | revokeFamily family => exact owned_quiet owned issued allowed rfl
  | pruneFamily family => exact owned_quiet owned issued allowed rfl
  | login user => exact owned_quiet owned issued allowed rfl
  | logout session => exact owned_quiet owned issued allowed rfl
  | startDevice => exact owned_quiet owned issued allowed rfl
  | approveDevice code approver => exact owned_quiet owned issued allowed rfl
  | deliverDevice code scope perms => exact owned_quiet owned issued allowed rfl
  | cancelDevice code => exact owned_quiet owned issued allowed rfl
  | issueArtifact principal invite => exact owned_quiet owned issued allowed rfl
  | dropArtifact key => exact owned_quiet owned issued allowed rfl

/-! ## The invariant -/

/-- What every reachable state of the identity machine satisfies. -/
structure Inv (s : State) : Prop where
  /-- The core satisfies the gate's invariant and its scope table is closed. -/
  core : CoreInv s.core
  /-- No credential's identifier is newer than the identifier counter. -/
  issued : TokensIssued s
  /-- Every row for an organization's scope belongs to that organization. -/
  rows : OrgRows s.core
  /-- Every organization that exists has a live human owner. -/
  owned : Owned s

/-- A new instance satisfies the invariant. -/
theorem Inv.initial : Inv State.initial := by
  refine ⟨⟨Gate.Inv.initial, Reparent.Closed.initial⟩, ?_, ?_, ?_⟩
  · refine ⟨Nat.le_refl _, fun token mem => ?_⟩
    simp [State.initial, Gate.State.initial] at mem
  · intro row mem org named
    simp only [State.initial, Gate.State.initial, List.mem_singleton] at mem
    rw [mem] at named
    simp [orgScope] at named
  · intro org exists_
    simp [State.initial, Gate.State.initial] at exists_

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  exact ⟨inv.core.reach (core_run inv.issued allowed), inv.issued.step e,
    orgRows_fold inv.rows (coreEvents_shaped allowed), inv.owned.step inv.issued inv.rows allowed⟩

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- In every reachable state, every organization that exists, active or
soft-deleted, has a membership with the owner role at its scope, held by a
user, recorded for that user's current incarnation. -/
theorem every_org_owned {t : State} (run : Star (Step tm) State.initial t) {org : Nat}
    (exists_ : t.core.orgs org ≠ none) :
    ∃ m ∈ t.core.memberships, m.scope = orgScope org ∧ m.role = .owner ∧
      t.human m.principal = true ∧ t.core.principals m.principal = some m.incarnation :=
  ownerAt_iff.mp ((Inv.reach Inv.initial run).owned org exists_)

/-- Last-owner protection and the gate's soundness hold together, of one
state and one membership table: in every reachable state every organization
has a live human owner, and every request admitted through any credential
kind resolved to an unrevoked credential of a current incarnation and was
authorized by the kernel on that owner's memberships, one of which is the
grant reported. -/
theorem owned_and_sound {t : State} (run : Star (Step tm) State.initial t) :
    (∀ org, t.core.orgs org ≠ none →
        ∃ m ∈ t.core.memberships, m.scope = orgScope org ∧ m.role = .owner ∧
          t.human m.principal = true ∧ t.core.principals m.principal = some m.incarnation) ∧
      ∀ ask grant, admit t ask = .ok grant →
        ∃ id token m, backing t ask.credential = some id ∧
          Gate.tokenOf t.core id = some token ∧ token.revoked = false ∧
          t.core.principals token.owner = some token.incarnation ∧
          m ∈ t.core.memberships ∧ m.principal = token.owner ∧
          m.incarnation = token.incarnation ∧ (m.scope, m.role) = grant ∧
          ask.clock < ask.expires := by
  refine ⟨fun org exists_ => every_org_owned run exists_, fun ask grant admitted => ?_⟩
  obtain ⟨id, resolved, decided⟩ := admit_sound admitted
  obtain ⟨token, _, found, live, current, _, unexpired, _, _, _⟩ := Gate.gate_sound decided
  obtain ⟨other, m, same, held, owner, incarnation, _, reported⟩ :=
    Gate.admit_from_membership decided
  have one : other = token := by
    have both := same.symm.trans found
    exact Option.some.inj both
  subst one
  exact ⟨id, other, m, resolved, found, live, current, held, owner, incarnation, reported,
    unexpired⟩

/-- In every reachable state the core satisfies everything proved of
`Hub.Iam.Gate` and `Hub.Iam.Reparent`: no recorded incarnation is newer than
the counter, and the scope table is closed. -/
theorem core_invariants {t : State} (run : Star (Step tm) State.initial t) :
    Gate.Inv t.core ∧ Reparent.Closed t.core :=
  ⟨(Inv.reach Inv.initial run).core.gate, (Inv.reach Inv.initial run).core.closed⟩

end Hub.Iam.Identity
