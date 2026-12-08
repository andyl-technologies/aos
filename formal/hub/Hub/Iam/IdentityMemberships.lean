import Hub.Iam.IdentityUsable

/-!
# Where memberships can be, and which transactions touch them

Two facts about the identity machine's membership table that
`Hub.Iam.JoinedOwners` needs to show it equal to the owner machine's.

**Memberships are anchored.** Every membership is held at a scope that has a
row, by a principal that exists (`Anchored`). A membership is only ever
granted at an existing scope to a live principal; deleting a principal
deletes its memberships; and the only step that removes scope rows, the
purge of an organization, removes the memberships at exactly those scopes.
So a newly created organization starts with no members but its founder, and
a newly created principal holds nothing, even when the numeric identifier
was used before.

**Most transactions leave memberships alone.** The transactions that issue,
revoke, and prune credentials, families, sessions, device grants, and
artifacts, and those that add or move a scope, change neither the membership
table, nor which organizations exist or their status, nor which principals
are users (`plain_same`).

## Theorems

* `anchored_applyCore`, `anchored_fold`: a core step that grants only at an
  existing scope keeps memberships anchored.
* `coreEvents_grant`: which transactions contain a grant, and of what.
* `Anchored.initial`, `Anchored.step`, `Anchored.reach`: memberships are
  anchored in every reachable state.
* `no_stale_membership`: no membership is held at a scope without a row.
* `silent_applyCore`, `silent_fold`, `coreEvents_silent`, `plain_same`: the
  transactions that leave memberships, organizations, and the user flag
  alone.
-/

namespace Hub.Iam.Identity

variable {tm : Timing}

/-! ## Anchored memberships -/

/-- Every membership is held at a scope that has a row, by a principal that
exists. -/
def Anchored (core : Gate.State) : Prop :=
  ∀ m ∈ core.memberships,
    (∃ row ∈ core.scopes, row.scope = m.scope) ∧ (core.principals m.principal).isSome = true

/-- An allowed core step keeps memberships anchored, provided a grant is at a
scope that has a row. -/
theorem anchored_applyCore {core : Gate.State} {ce : CoreEvent} (anchored : Anchored core)
    (allowed : CoreAllowed core ce)
    (placed : ∀ principal scope role, ce = .gate (.grant principal scope role) →
      ∃ row ∈ core.scopes, row.scope = scope) :
    Anchored (applyCore tm core ce) := by
  intro m mem
  cases ce with
  | move scope parent =>
    obtain ⟨principals, _, memberships, _, _⟩ := Reparent.move_fields core scope parent
    simp only [applyCore, memberships] at mem
    obtain ⟨⟨row, held, named⟩, live⟩ := anchored m mem
    refine ⟨?_, by simpa only [applyCore, principals] using live⟩
    simp only [applyCore, Reparent.move]
    split
    · refine ⟨Reparent.moved scope _ row, List.mem_map_of_mem held, ?_⟩
      simp only [Reparent.moved]
      split <;> exact named
    · exact ⟨row, held, named⟩
  | gate e =>
    cases e with
    | createPrincipal id =>
      obtain ⟨placed_, live⟩ := anchored m mem
      refine ⟨placed_, ?_⟩
      by_cases same : m.principal = id
      · simp [applyCore, Gate.apply, same]
      · simpa [applyCore, Gate.apply, Map.set_other _ _ same] using live
    | deletePrincipal id =>
      simp only [applyCore, Gate.apply, List.mem_filter, decide_eq_true_eq] at mem
      obtain ⟨placed_, live⟩ := anchored m mem.1
      exact ⟨placed_, by simpa [applyCore, Gate.apply, Map.erase_other _ mem.2] using live⟩
    | grant principal scope role =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact anchored m (List.mem_filter.mp old).1
      · subst new
        exact ⟨placed principal scope role rfl, allowed⟩
    | revoke principal scope => exact anchored m (List.mem_filter.mp mem).1
    | createOrg org scope =>
      obtain ⟨⟨row, held, named⟩, live⟩ := anchored m mem
      exact ⟨⟨row, List.mem_append_left _ held, named⟩, live⟩
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem ⊢
      split at mem
      · obtain ⟨⟨row, held, named⟩, live⟩ := anchored m mem
        exact ⟨⟨row, List.mem_append_left _ held, named⟩, live⟩
      · exact anchored m mem
    | purgeOrg org clock =>
      simp only [applyCore, Gate.apply, List.mem_filter, Bool.not_eq_true',
        List.contains_eq_mem, decide_eq_false_iff_not] at mem
      obtain ⟨⟨row, held, named⟩, live⟩ := anchored m mem.1
      refine ⟨⟨row, ?_, named⟩, live⟩
      simp only [applyCore, Gate.apply, List.mem_filter, decide_eq_true_eq]
      refine ⟨held, fun inside => mem.2 ?_⟩
      simp only [Gate.scopesOf, List.mem_map, List.mem_filter, decide_eq_true_eq]
      exact ⟨row, ⟨held, inside⟩, named⟩
    | issueToken id owner scope perms => exact anchored m mem
    | revokeToken id => exact anchored m mem
    | pruneToken id => exact anchored m mem
    | softDeleteOrg org clock => exact anchored m mem
    | restoreOrg org => exact anchored m mem

/-- An allowed chain of core steps with no grant keeps memberships
anchored. -/
theorem anchored_fold {core : Gate.State} {events : List CoreEvent} (anchored : Anchored core)
    (chain : Chain tm core events)
    (none_ : ∀ principal scope role, CoreEvent.gate (.grant principal scope role) ∉ events) :
    Anchored (events.foldl (applyCore tm) core) := by
  induction events generalizing core with
  | nil => exact anchored
  | cons first rest ih =>
    obtain ⟨allowed, later⟩ := chain
    refine ih (anchored_applyCore anchored allowed fun principal scope role is => ?_) later
      fun principal scope role mem => none_ principal scope role (List.mem_cons_of_mem _ mem)
    exact absurd (is ▸ List.mem_cons_self) (none_ principal scope role)

/-- A transaction contains a grant only if it is a grant, the creation of an
organization (the founder's owner role at the organization's scope), or the
consumption of an invitation (the invited role at the invited scope). -/
theorem coreEvents_grant {s : State} {e : Event} {principal : Nat} {scope : Scope} {role : Role}
    (mem : CoreEvent.gate (.grant principal scope role) ∈ coreEvents s e) :
    e = .grant principal scope role ∨
      (∃ org, e = .createOrg org principal ∧ scope = orgScope org ∧ role = .owner) ∨
      ∃ key row, e = .consumeArtifact key ∧ artifactOf s key = some row ∧
        row.principal = principal ∧ row.invite = some (scope, role) := by
  cases e with
  | grant p at_ given =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.grant.injEq] at mem
    obtain ⟨rfl, rfl, rfl⟩ := mem
    exact .inl rfl
  | createOrg org founder =>
    simp only [coreEvents, List.mem_cons, CoreEvent.gate.injEq, Gate.Event.grant.injEq,
      reduceCtorEq, false_or, List.not_mem_nil, or_false] at mem
    obtain ⟨rfl, rfl, rfl⟩ := mem
    exact .inr (.inl ⟨org, rfl, rfl, rfl⟩)
  | consumeArtifact key =>
    simp only [coreEvents] at mem
    cases found : artifactOf s key with
    | none => simp [found] at mem
    | some row =>
      simp only [found] at mem
      cases invited : row.invite with
      | none => simp [invited] at mem
      | some to =>
        obtain ⟨at_, given⟩ := to
        simp only [invited, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.grant.injEq] at mem
        obtain ⟨rfl, rfl, rfl⟩ := mem
        exact .inr (.inr ⟨key, row, rfl, found, rfl, invited⟩)
  | revokeFamily family =>
    simp only [coreEvents, revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | logout session =>
    simp only [coreEvents, revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | deliverDevice code at_ perms =>
    simp only [coreEvents] at mem
    repeat' split at mem
    all_goals simp at mem
  | _ => simp [coreEvents] at mem

/-- A new instance has no memberships. -/
theorem Anchored.initial : Anchored State.initial.core := by
  simp [Anchored, State.initial, Gate.State.initial]

/-- A scope the gate's lookup finds has a row. -/
theorem row_of_lookup {core : Gate.State} {scope : Scope}
    (found : (Gate.rowOf core scope).isSome = true) : ∃ row ∈ core.scopes, row.scope = scope := by
  cases held : Gate.rowOf core scope with
  | none => simp [held] at found
  | some row => exact ⟨row, (Reparent.rowOf_mem held).1, (Reparent.rowOf_mem held).2⟩

/-- Every transaction keeps memberships anchored. -/
theorem Anchored.step {s t : State} (inv : Inv s) (anchored : Anchored s.core)
    (step : Step tm s t) : Anchored t.core := by
  obtain ⟨e, allowed, rfl⟩ := step
  have chain := core_chain inv.issued allowed
  cases e with
  | grant principal scope role =>
    exact anchored_applyCore (tm := tm) anchored chain.1 fun p at_ given is => by
      cases is
      exact row_of_lookup allowed.2.1
  | createOrg org founder =>
    obtain ⟨first, second, _⟩ := chain
    refine anchored_applyCore (tm := tm)
      (anchored_applyCore (tm := tm) anchored first fun p at_ given is => by cases is)
      second fun p at_ given is => ?_
    cases is
    exact ⟨⟨orgScope org, [orgScope org, .instance], some org⟩,
      by simp [applyCore, Gate.apply], rfl⟩
  | consumeArtifact key =>
    simp only [Allowed, consumable] at allowed
    change Anchored ((coreEvents s (.consumeArtifact key)).foldl (applyCore tm) s.core)
    change Chain tm s.core (coreEvents s (.consumeArtifact key)) at chain
    simp only [coreEvents] at chain ⊢
    cases found : artifactOf s key with
    | none => simp [found] at allowed
    | some row =>
      simp only [found] at chain allowed ⊢
      cases invited : row.invite with
      | none =>
        simp only [invited] at chain ⊢
        exact anchored_applyCore (tm := tm) anchored chain.1 fun p at_ given is => by cases is
      | some to =>
        obtain ⟨at_, given⟩ := to
        simp only [invited, Bool.and_eq_true] at chain allowed ⊢
        refine anchored_applyCore (tm := tm) anchored chain.1 fun p place role is => ?_
        cases is
        have loaded := allowed.2.1
        simp only [Gate.contextOf] at loaded
        cases held : Gate.rowOf s.core at_ with
        | none => simp [held] at loaded
        | some scopeRow => exact row_of_lookup (by simp [held])
  | _ =>
    exact anchored_fold anchored chain fun p at_ given mem => by
      have := coreEvents_grant mem
      simp at this

/-- Memberships are anchored along every run. -/
theorem Anchored.reach {s t : State} (inv : Inv s) (anchored : Anchored s.core)
    (run : Star (Step tm) s t) : Anchored t.core := by
  have both : Inv t ∧ Anchored t.core :=
    Star.invariant (inv := fun u => Inv u ∧ Anchored u.core) (step := Step tm)
      (fun _ _ held step => ⟨held.1.step step, held.2.step held.1 step⟩) run ⟨inv, anchored⟩
  exact both.2

/-- No membership is held at a scope that has no row: when a scope is
created, nobody already holds a role at it. -/
theorem no_stale_membership {core : Gate.State} (anchored : Anchored core) {scope : Scope}
    (absent : Gate.rowOf core scope = none) : ∀ m ∈ core.memberships, m.scope ≠ scope := by
  intro m mem named
  obtain ⟨⟨row, held, same⟩, _⟩ := anchored m mem
  exact Reparent.rowOf_none absent row held (same.trans named)

/-! ## Transactions that leave memberships alone -/

/-- The core steps that change neither memberships nor organizations. -/
def Silent : CoreEvent → Bool
  | .move _ _ => true
  | .gate (.issueToken _ _ _ _) | .gate (.revokeToken _) | .gate (.pruneToken _)
  | .gate (.addScope _ _) => true
  | _ => false

/-- A silent core step changes neither memberships nor organizations. -/
theorem silent_applyCore {core : Gate.State} {ce : CoreEvent} (silent : Silent ce = true) :
    (applyCore tm core ce).memberships = core.memberships ∧
      (applyCore tm core ce).orgs = core.orgs := by
  cases ce with
  | move scope parent =>
    obtain ⟨_, _, memberships, _, orgs⟩ := Reparent.move_fields core scope parent
    exact ⟨memberships, orgs⟩
  | gate e =>
    cases e with
    | addScope scope parent =>
      simp only [applyCore, Gate.apply]
      split <;> exact ⟨rfl, rfl⟩
    | issueToken id owner scope perms => exact ⟨rfl, rfl⟩
    | revokeToken id => exact ⟨rfl, rfl⟩
    | pruneToken id => exact ⟨rfl, rfl⟩
    | _ => simp [Silent] at silent

/-- Silent core steps change neither memberships nor organizations. -/
theorem silent_fold {core : Gate.State} {events : List CoreEvent}
    (silent : ∀ ce ∈ events, Silent ce = true) :
    (events.foldl (applyCore tm) core).memberships = core.memberships ∧
      (events.foldl (applyCore tm) core).orgs = core.orgs := by
  induction events generalizing core with
  | nil => exact ⟨rfl, rfl⟩
  | cons first rest ih =>
    obtain ⟨memberships, orgs⟩ := ih (core := applyCore tm core first)
      fun ce mem => silent ce (List.mem_cons_of_mem _ mem)
    obtain ⟨first_, second⟩ := silent_applyCore (tm := tm) (core := core)
      (silent first List.mem_cons_self)
    exact ⟨memberships.trans first_, orgs.trans second⟩

/-- The transactions that touch neither memberships, nor organizations, nor
which principals are users. -/
def plain : Event → Bool
  | .addScope _ _ | .moveScope _ _ | .issueToken _ _ _ _ | .revokeToken _ | .pruneToken _
  | .startFamily _ | .revokeFamily _ | .pruneFamily _ | .login _ | .logout _ | .startDevice
  | .approveDevice _ _ | .deliverDevice _ _ _ | .cancelDevice _ | .issueArtifact _ _
  | .dropArtifact _ => true
  | _ => false

/-- The core steps of a plain transaction are silent. -/
theorem coreEvents_silent {s : State} {e : Event} (quiet : plain e = true) :
    ∀ ce ∈ coreEvents s e, Silent ce = true := by
  intro ce mem
  cases e <;> first
    | (simp [plain] at quiet; done)
    | (simp only [coreEvents, revoking] at mem
       repeat' split at mem
       all_goals first
         | (simp only [List.mem_singleton] at mem; subst mem; rfl)
         | simp at mem)

/-- A plain transaction changes neither memberships, nor organizations, nor
which principals are users. -/
theorem plain_same {s : State} {e : Event} (quiet : plain e = true) :
    (apply tm s e).core.memberships = s.core.memberships ∧
      (apply tm s e).core.orgs = s.core.orgs ∧ (apply tm s e).human = s.human := by
  obtain ⟨memberships, orgs⟩ := silent_fold (tm := tm) (core := s.core) (coreEvents_silent quiet)
  refine ⟨memberships, orgs, ?_⟩
  cases e <;> first | rfl | simp [plain] at quiet

end Hub.Iam.Identity
