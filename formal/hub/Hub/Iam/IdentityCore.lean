import Hub.Iam.Identity
import Hub.Iam.Identifiers

/-!
# The identity machine: its core is the gate's machine

`Hub.Iam.Identity` changes the gate's rows only by short lists of core steps
(`coreEvents`). This module proves that those lists are runs of the machine
of `Hub.Iam.Gate` extended with the moves of `Hub.Iam.Reparent`, and derives
the facts about the core that the joint invariant in
`Hub.Iam.IdentityInvariant` is built from.

**The core takes only its own steps.** `core_chain` shows that for an allowed
transaction each core step is an allowed step of `Hub.Iam.Gate` or an allowed
move, in the state the earlier ones leave. So the core of every reachable
identity state is a reachable state of that machine (`core_run`), and its
invariants carry over without being proved again.

**Identifiers stay within the counter.** A transaction that issues a
credential gives it `issued + 1` and advances the counter past it
(`coreEvents_issue`). `TokensIssued` says that neither a credential in the
table nor the gate's own high-water mark is newer than the counter, which is
what makes the gate's "larger than every identifier issued" guard true here
(`TokensIssued.step`).

**An organization's scope row belongs to that organization** (`OrgRows`),
which is what lets a purge remove exactly the purged organization's rows.

## Theorems

* `chain_run`, `revoking_chain`, `core_chain`, `core_run`: the core of an
  allowed transaction's result is reached by steps of the gate's machine and
  moves.
* `gateInv_move`, `CoreInv.step`, `CoreInv.reach`: the core's invariant is
  preserved.
* `tokens_applyCore`, `tokens_fold`, `lastToken_applyCore`, `lastToken_fold`,
  `coreEvents_issue`, `TokensIssued.step`: credential identifiers and the
  gate's high-water mark stay within the counter.
* `orgRows_applyCore`, `orgRows_fold`, `revoking_shaped`, `coreEvents_shaped`:
  an organization's scope row belongs to that organization.
-/

namespace Hub.Iam.Identity

open Hub.Iam.Gate (Membership Token ScopeRow)

variable {tm : Timing}

/-! ## The core takes only its own steps -/

/-- When one core step may happen. -/
def CoreAllowed (core : Gate.State) : CoreEvent → Prop
  | .gate e => Gate.Allowed core e
  | .move scope parent => Reparent.mayMove core scope parent = true

/-- A list of core steps each of which is allowed in the state the earlier
ones leave. -/
def Chain (tm : Timing) (core : Gate.State) : List CoreEvent → Prop
  | [] => True
  | first :: rest => CoreAllowed core first ∧ Chain tm (applyCore tm core first) rest

/-- A chain of allowed core steps is a run of the scope-and-gate machine. -/
theorem chain_run {core : Gate.State} {events : List CoreEvent} (chain : Chain tm core events) :
    Star (Reparent.Step tm) core (events.foldl (applyCore tm) core) := by
  induction events generalizing core with
  | nil => exact .refl _
  | cons first rest ih =>
    obtain ⟨allowed, later⟩ := chain
    refine Star.head ?_ (ih later)
    cases first with
    | gate e => exact .inl ⟨e, allowed, rfl⟩
    | move scope parent => exact .inr ⟨scope, parent, allowed, rfl⟩

/-- The core steps that revoke a credential are allowed. -/
theorem revoking_chain (s : State) (token : Nat) : Chain tm s.core (revoking s token) := by
  unfold revoking
  split
  · next found =>
    cases held : Gate.tokenOf s.core token with
    | none => simp [held] at found
    | some row =>
      exact ⟨⟨row, List.mem_of_find?_eq_some held, by simpa using List.find?_some held⟩, trivial⟩
  · trivial

/-- Neither the gate's high-water mark nor any credential's identifier is
newer than the counter identifiers are drawn from. -/
def TokensIssued (s : State) : Prop :=
  s.core.lastToken ≤ s.issued ∧ ∀ token ∈ s.core.tokens, token.id ≤ s.issued

/-- The core steps of an allowed transaction are each allowed in turn. -/
theorem core_chain {s : State} {e : Event} (issued : TokensIssued s) (allowed : Allowed tm s e) :
    Chain tm s.core (coreEvents s e) := by
  have fresh : s.core.lastToken < s.issued + 1 := Nat.lt_succ_of_le issued.1
  cases e with
  | createPrincipal id human => exact ⟨allowed, trivial⟩
  | deletePrincipal id => exact ⟨allowed.1, trivial⟩
  | createOrg org founder =>
    exact ⟨⟨allowed.1, allowed.2.1⟩, allowed.2.2.1, trivial⟩
  | grant principal scope role => exact ⟨allowed.1, trivial⟩
  | revoke principal scope => exact ⟨allowed.1, trivial⟩
  | softDeleteOrg org clock => exact ⟨allowed, trivial⟩
  | restoreOrg org => exact ⟨allowed, trivial⟩
  | purgeOrg org clock => exact ⟨allowed, trivial⟩
  | addScope scope parent => exact ⟨allowed.1, trivial⟩
  | moveScope scope parent => exact ⟨allowed, trivial⟩
  | issueToken minter owner scope perms => exact ⟨⟨allowed.1, fresh⟩, trivial⟩
  | revokeToken id => exact ⟨allowed, trivial⟩
  | pruneToken id => exact ⟨allowed, trivial⟩
  | revokeFamily family =>
    simp only [coreEvents]
    split
    · exact revoking_chain s _
    · trivial
  | login user => exact ⟨⟨allowed.1, fresh⟩, trivial⟩
  | logout session =>
    simp only [coreEvents]
    split
    · exact revoking_chain s _
    · trivial
  | deliverDevice code scope perms =>
    simp only [Allowed, deliverable] at allowed
    simp only [coreEvents]
    split
    · next approver incarnation found =>
      simp only [found, decide_eq_true_eq] at allowed
      exact ⟨⟨by simp [allowed], fresh⟩, trivial⟩
    · trivial
  | consumeArtifact key =>
    simp only [Allowed, consumable] at allowed
    simp only [coreEvents]
    split
    · next row found =>
      simp only [found, Bool.and_eq_true, decide_eq_true_eq] at allowed
      split
      · exact ⟨by simp [CoreAllowed, Gate.Allowed, allowed.1], trivial⟩
      · exact ⟨⟨by simp [allowed.1], fresh⟩, trivial⟩
    · trivial
  | startFamily token => trivial
  | pruneFamily family => trivial
  | startDevice => trivial
  | approveDevice code approver => trivial
  | cancelDevice code => trivial
  | issueArtifact principal invite => trivial
  | dropArtifact key => trivial

/-- The core of an allowed transaction's result is reached from the core
before it by steps of `Hub.Iam.Gate` and moves of `Hub.Iam.Reparent` alone.
Every invariant of those machines therefore holds of the core here. -/
theorem core_run {s : State} {e : Event} (issued : TokensIssued s) (allowed : Allowed tm s e) :
    Star (Reparent.Step tm) s.core (apply tm s e).core :=
  chain_run (core_chain issued allowed)

/-! ## What a core step changes -/

/-- The gate's invariant survives a move, which rewrites closures only. -/
theorem gateInv_move {core : Gate.State} (inv : Gate.Inv core) (scope parent : Scope) :
    Gate.Inv (Reparent.move core scope parent) := by
  obtain ⟨principals, minted, memberships, _, _⟩ := Reparent.move_fields core scope parent
  exact ⟨by rw [principals, minted]; exact inv.principalsFresh,
    by rw [memberships, minted]; exact inv.membershipsFresh⟩

/-- What the core satisfies in every reachable state: the gate's invariant
and a closed scope table. -/
structure CoreInv (core : Gate.State) : Prop where
  /-- No recorded incarnation is newer than the incarnation counter. -/
  gate : Gate.Inv core
  /-- The scope table is closed. -/
  closed : Reparent.Closed core

/-- Every step of the scope-and-gate machine preserves the core's invariant. -/
theorem CoreInv.step {core next : Gate.State} (inv : CoreInv core)
    (step : Reparent.Step tm core next) : CoreInv next := by
  refine ⟨?_, inv.closed.step step⟩
  rcases step with gateStep | ⟨scope, parent, _, rfl⟩
  · exact inv.gate.step gateStep
  · exact gateInv_move inv.gate scope parent

/-- The core's invariant holds after any run of the scope-and-gate machine. -/
theorem CoreInv.reach {core next : Gate.State} (inv : CoreInv core)
    (run : Star (Reparent.Step tm) core next) : CoreInv next :=
  Star.invariant (inv := CoreInv) (step := Reparent.Step tm)
    (fun _ _ held step => held.step step) run inv

/-- A credential in the table after a core step has the identifier of one
that was there before, or is the one the step issued. -/
theorem tokens_applyCore {core : Gate.State} {ce : CoreEvent} {token : Token}
    (mem : token ∈ (applyCore tm core ce).tokens) :
    (∃ old ∈ core.tokens, old.id = token.id) ∨
      ∃ owner scope perms, ce = .gate (.issueToken token.id owner scope perms) := by
  cases ce with
  | move scope parent =>
    simp only [applyCore, (Reparent.move_fields core scope parent).2.2.2.1] at mem
    exact .inl ⟨token, mem, rfl⟩
  | gate g =>
    cases g with
    | issueToken id owner scope perms =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl ⟨token, old, rfl⟩
      · exact .inr ⟨owner, scope, perms, by rw [new]⟩
    | revokeToken id =>
      simp only [applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      exact .inl ⟨old, held, by split <;> rfl⟩
    | pruneToken id => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl⟩
    | purgeOrg org clock => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl⟩
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem
      split at mem <;> exact .inl ⟨token, mem, rfl⟩
    | createPrincipal id => exact .inl ⟨token, mem, rfl⟩
    | deletePrincipal id => exact .inl ⟨token, mem, rfl⟩
    | grant principal scope role => exact .inl ⟨token, mem, rfl⟩
    | revoke principal scope => exact .inl ⟨token, mem, rfl⟩
    | createOrg org scope => exact .inl ⟨token, mem, rfl⟩
    | softDeleteOrg org clock => exact .inl ⟨token, mem, rfl⟩
    | restoreOrg org => exact .inl ⟨token, mem, rfl⟩

/-- After a list of core steps, every credential has the identifier of one
that was there before or of one a step in the list issued. -/
theorem tokens_fold {core : Gate.State} {events : List CoreEvent} {token : Token}
    (mem : token ∈ (events.foldl (applyCore tm) core).tokens) :
    (∃ old ∈ core.tokens, old.id = token.id) ∨
      ∃ owner scope perms, CoreEvent.gate (.issueToken token.id owner scope perms) ∈ events := by
  induction events generalizing core with
  | nil => exact .inl ⟨token, mem, rfl⟩
  | cons first rest ih =>
    rcases ih mem with ⟨mid, held, same⟩ | ⟨owner, scope, perms, later⟩
    · rcases tokens_applyCore held with ⟨old, before, named⟩ | ⟨owner, scope, perms, issued⟩
      · exact .inl ⟨old, before, named.trans same⟩
      · exact .inr ⟨owner, scope, perms, by rw [← same, issued]; exact List.mem_cons_self⟩
    · exact .inr ⟨owner, scope, perms, List.mem_cons_of_mem _ later⟩

/-- A credential a transaction issues takes the next identifier, and the
transaction advances the counter past it. -/
theorem coreEvents_issue {s : State} {e : Event} {id owner : Nat} {scope : Scope}
    {perms : List Permission}
    (mem : CoreEvent.gate (.issueToken id owner scope perms) ∈ coreEvents s e) :
    id = s.issued + 1 ∧ 1 ≤ minted s e := by
  cases e with
  | issueToken minter holder at_ stored =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq]
      at mem
    exact ⟨mem.1, by simp [minted]⟩
  | login user =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq]
      at mem
    exact ⟨mem.1, by simp [minted]⟩
  | deliverDevice code at_ stored =>
    simp only [coreEvents] at mem
    split at mem
    · simp only [List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq] at mem
      exact ⟨mem.1, by simp [minted]⟩
    · simp at mem
  | consumeArtifact key =>
    simp only [coreEvents] at mem
    split at mem
    · next row found =>
      split at mem
      · simp at mem
      · next link =>
        simp only [List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq] at mem
        obtain ⟨key_, principal, incarnation, invite⟩ := row
        simp only at link
        subst link
        exact ⟨mem.1, by simp [minted, found]⟩
    · simp at mem
  | revokeFamily family =>
    simp only [coreEvents] at mem
    split at mem
    · unfold revoking at mem
      split at mem <;> simp at mem
    · simp at mem
  | logout session =>
    simp only [coreEvents] at mem
    split at mem
    · unfold revoking at mem
      split at mem <;> simp at mem
    · simp at mem
  | createPrincipal id human => simp [coreEvents] at mem
  | deletePrincipal id => simp [coreEvents] at mem
  | createOrg org founder => simp [coreEvents] at mem
  | grant principal scope role => simp [coreEvents] at mem
  | revoke principal scope => simp [coreEvents] at mem
  | softDeleteOrg org clock => simp [coreEvents] at mem
  | restoreOrg org => simp [coreEvents] at mem
  | purgeOrg org clock => simp [coreEvents] at mem
  | addScope scope parent => simp [coreEvents] at mem
  | moveScope scope parent => simp [coreEvents] at mem
  | revokeToken id => simp [coreEvents] at mem
  | pruneToken id => simp [coreEvents] at mem
  | startFamily token => simp [coreEvents] at mem
  | pruneFamily family => simp [coreEvents] at mem
  | startDevice => simp [coreEvents] at mem
  | approveDevice code approver => simp [coreEvents] at mem
  | cancelDevice code => simp [coreEvents] at mem
  | issueArtifact principal invite => simp [coreEvents] at mem
  | dropArtifact key => simp [coreEvents] at mem

/-- The gate's high-water mark after a core step is the old one or the
identifier the step issued. -/
theorem lastToken_applyCore (core : Gate.State) (ce : CoreEvent) :
    (applyCore tm core ce).lastToken = core.lastToken ∨
      ∃ owner scope perms,
        ce = .gate (.issueToken (applyCore tm core ce).lastToken owner scope perms) := by
  cases ce with
  | move scope parent => exact .inl (Reparent.move_lastToken core scope parent)
  | gate g =>
    rcases Gate.lastToken_apply (tm := tm) core g with same | ⟨owner, scope, perms, issued⟩
    · exact .inl same
    · exact .inr ⟨owner, scope, perms, congrArg CoreEvent.gate issued⟩

/-- After a list of core steps, the gate's high-water mark is the old one or
the identifier one of the steps issued. -/
theorem lastToken_fold (core : Gate.State) (events : List CoreEvent) :
    (events.foldl (applyCore tm) core).lastToken = core.lastToken ∨
      ∃ owner scope perms,
        CoreEvent.gate (.issueToken (events.foldl (applyCore tm) core).lastToken owner scope perms)
          ∈ events := by
  induction events generalizing core with
  | nil => exact .inl rfl
  | cons first rest ih =>
    rcases ih (applyCore tm core first) with same | ⟨owner, scope, perms, later⟩
    · rcases lastToken_applyCore (tm := tm) core first with kept | ⟨owner, scope, perms, issued⟩
      · exact .inl (same.trans kept)
      · refine .inr ⟨owner, scope, perms, ?_⟩
        simp only [List.foldl_cons, same]
        rw [← issued]
        exact List.mem_cons_self
    · exact .inr ⟨owner, scope, perms, List.mem_cons_of_mem _ later⟩

/-- Every transaction keeps credential identifiers and the gate's high-water
mark within the counter. -/
theorem TokensIssued.step {s : State} (issued : TokensIssued s) (e : Event) :
    TokensIssued (apply tm s e) := by
  constructor
  · rcases lastToken_fold (tm := tm) s.core (coreEvents s e) with same | ⟨owner, scope, perms, new⟩
    · have := issued.1
      simp only [apply, coreAfter, same]
      omega
    · have ⟨named, drawn⟩ := coreEvents_issue new
      simp only [apply, coreAfter]
      omega
  · intro token mem
    rcases tokens_fold mem with ⟨old, held, same⟩ | ⟨owner, scope, perms, new⟩
    · have := issued.2 old held
      simp only [apply]
      omega
    · have ⟨named, drawn⟩ := coreEvents_issue new
      simp only [apply]
      omega

/-! ## Organization scopes -/

/-- Every row for an organization's own scope belongs to that organization. -/
def OrgRows (core : Gate.State) : Prop :=
  ∀ row ∈ core.scopes, ∀ org, row.scope = orgScope org → row.org = some org

/-- The core steps a transaction may contain: an organization is created
under its own scope, and only a project, registry, or cache is added beneath
another scope. -/
def Shaped : CoreEvent → Prop
  | .gate (.createOrg org scope) => scope = orgScope org
  | .gate (.addScope scope _) => Reparent.movable scope = true
  | _ => True

/-- A shaped core step keeps organization rows with their organizations. -/
theorem orgRows_applyCore {core : Gate.State} {ce : CoreEvent} (rows : OrgRows core)
    (shaped : Shaped ce) : OrgRows (applyCore tm core ce) := by
  cases ce with
  | move scope parent =>
    intro row mem org named
    simp only [applyCore, Reparent.move] at mem
    split at mem
    · simp only [List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      simp only [Reparent.moved_scope] at named
      simpa using rows old held org named
    · exact rows row mem org named
  | gate g =>
    cases g with
    | createOrg org scope =>
      intro row mem other named
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact rows row old other named
      · subst new
        simp only [Shaped] at shaped
        simp only [shaped, orgScope, Scope.resource.injEq, true_and] at named
        rw [named]
    | addScope scope parent =>
      intro row mem other named
      simp only [applyCore, Gate.apply] at mem
      split at mem
      · simp only [List.mem_append, List.mem_singleton] at mem
        rcases mem with old | new
        · exact rows row old other named
        · subst new
          simp only [Shaped] at shaped
          simp only at named
          simp [named, orgScope, Reparent.movable] at shaped
      · exact rows row mem other named
    | purgeOrg org clock =>
      exact fun row mem other named => rows row (List.mem_filter.mp mem).1 other named
    | createPrincipal id => exact rows
    | deletePrincipal id => exact rows
    | grant principal scope role => exact rows
    | revoke principal scope => exact rows
    | issueToken id owner scope perms => exact rows
    | revokeToken id => exact rows
    | pruneToken id => exact rows
    | softDeleteOrg org clock => exact rows
    | restoreOrg org => exact rows

/-- A list of shaped core steps keeps organization rows with their
organizations. -/
theorem orgRows_fold {core : Gate.State} {events : List CoreEvent} (rows : OrgRows core)
    (shaped : ∀ ce ∈ events, Shaped ce) : OrgRows (events.foldl (applyCore tm) core) := by
  induction events generalizing core with
  | nil => exact rows
  | cons first rest ih =>
    exact ih (orgRows_applyCore rows (shaped first List.mem_cons_self))
      fun ce mem => shaped ce (List.mem_cons_of_mem _ mem)

/-- The core steps that revoke a credential are shaped. -/
theorem revoking_shaped (s : State) (token : Nat) : ∀ ce ∈ revoking s token, Shaped ce := by
  intro ce mem
  unfold revoking at mem
  split at mem
  · simp only [List.mem_singleton] at mem
    subst mem
    trivial
  · simp at mem

/-- The core steps of an allowed transaction are shaped. -/
theorem coreEvents_shaped {s : State} {e : Event} (allowed : Allowed tm s e) :
    ∀ ce ∈ coreEvents s e, Shaped ce := by
  intro ce mem
  cases e with
  | createOrg org founder =>
    simp only [coreEvents, List.mem_cons, List.not_mem_nil, or_false] at mem
    rcases mem with rfl | rfl
    · rfl
    · trivial
  | addScope scope parent =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    exact allowed.2
  | revokeFamily family =>
    simp only [coreEvents] at mem
    split at mem
    · exact revoking_shaped s _ ce mem
    · simp at mem
  | logout session =>
    simp only [coreEvents] at mem
    split at mem
    · exact revoking_shaped s _ ce mem
    · simp at mem
  | deliverDevice code scope perms =>
    simp only [coreEvents] at mem
    split at mem
    · simp only [List.mem_singleton] at mem
      subst mem
      trivial
    · simp at mem
  | consumeArtifact key =>
    simp only [coreEvents] at mem
    split at mem
    · split at mem <;>
      · simp only [List.mem_singleton] at mem
        subst mem
        trivial
    · simp at mem
  | createPrincipal id human =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | deletePrincipal id =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | grant principal scope role =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | revoke principal scope =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | softDeleteOrg org clock =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | restoreOrg org =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | purgeOrg org clock =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | moveScope scope parent =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | issueToken minter owner scope perms =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | revokeToken id =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | pruneToken id =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | login user =>
    simp only [coreEvents, List.mem_singleton] at mem
    subst mem
    trivial
  | startFamily token => simp [coreEvents] at mem
  | pruneFamily family => simp [coreEvents] at mem
  | startDevice => simp [coreEvents] at mem
  | approveDevice code approver => simp [coreEvents] at mem
  | cancelDevice code => simp [coreEvents] at mem
  | issueArtifact principal invite => simp [coreEvents] at mem
  | dropArtifact key => simp [coreEvents] at mem

end Hub.Iam.Identity
