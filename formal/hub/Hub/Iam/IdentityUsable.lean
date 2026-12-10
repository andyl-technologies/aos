import Hub.Iam.IdentitySafety

/-!
# Which identity rows the gate still honors

`Hub.Iam.Identity.admit` resolves a request to a credential row and asks the
gate. Three facts about that row are independent of the request: the row
exists, it is not revoked, and its owner's current incarnation is the one it
was issued to. A credential with those three is *usable*; a family or a
session is usable when its own row exists (and, for a family, is not
revoked) and its backing credential is usable. A device grant or an artifact
is *open* in the identity machine while its row exists.

These are the identity machine's half of every agreement
`Hub.Iam.Joined` keeps with a protocol machine: a refresh family may rotate
only while its identity family is usable, a browser session is in force only
while its identity session is, and so on.

## Usable rows never come back

The property the agreement rests on: **no step of the identity machine makes
an existing identifier usable again.** A revoked credential stays revoked; a
deleted principal's incarnation is never current again, because a recreated
principal receives a newer incarnation than any credential records
(`Fresh`); a pruned row's identifier is never issued again, because
identifiers come from one counter. So if an identifier is usable after a
step, it was usable before the step or the step issued it
(`tokenUsable_step`, `familyUsable_step`, `sessionUsable_step`,
`deviceOpen_step`, `artifactOpen_step`).

A protocol machine can therefore treat "the identity row stopped being
usable" as final and end its own row in the same transaction.

## Open rows name live principals

A device grant that has been approved names the approver's current
incarnation, and an artifact names the current incarnation of the principal
it is for, in every reachable state (`Attached`): deleting a principal
removes the grants it approved and the artifacts issued to it in the same
transaction, and nothing else changes an incarnation.

## Theorems

* `admits_usable`: an admitted request rides on a usable credential, family,
  or session.
* `Fresh.step`, `Fresh.reach`: no credential records an incarnation newer than
  the incarnation counter.
* `tokenUsable_step`, `familyUsable_step`, `sessionUsable_step`: a credential,
  family, or session usable after a step was usable before it or was issued
  by it.
* `deviceOpen_step`, `artifactOpen_step`: the same for open device grants and
  artifacts.
* `current_applyCore`, `current_fold`, `coreEvents_delete`, `current_step`: a
  principal stays current, with the same incarnation, across every
  transaction except its own deletion.
* `Attached.initial`, `Attached.step`, `Attached.reach`: approved device
  grants and artifacts name current incarnations.
-/

namespace Hub.Iam.Identity

variable {tm : Timing}

/-! ## Usable rows -/

/-- Whether some credential row with this identifier is unrevoked and owned
by the incarnation it was issued to. -/
def tokenUsable (core : Gate.State) (id : Nat) : Bool :=
  core.tokens.any fun token =>
    decide (token.id = id) && !token.revoked &&
      decide (core.principals token.owner = some token.incarnation)

/-- Whether a refresh family is unrevoked and its backing credential usable. -/
def familyUsable (s : State) (id : Nat) : Bool :=
  s.families.any fun row => decide (row.id = id) && !row.revoked && tokenUsable s.core row.token

/-- Whether a session exists and its backing credential is usable. -/
def sessionUsable (s : State) (id : Nat) : Bool :=
  s.sessions.any fun row => decide (row.id = id) && tokenUsable s.core row.token

/-- Whether a device grant is waiting to be approved or delivered. -/
def deviceOpen (s : State) (code : Nat) : Bool :=
  s.devices.any fun row => decide (row.code = code)

/-- Whether an artifact is waiting to be consumed. -/
def artifactOpen (s : State) (key : Nat) : Bool :=
  s.artifacts.any fun row => decide (row.key = key)

/-- A usable credential has an unrevoked row of a current incarnation. -/
theorem tokenUsable_iff {core : Gate.State} {id : Nat} :
    tokenUsable core id = true ↔
      ∃ token ∈ core.tokens, token.id = id ∧ token.revoked = false ∧
        core.principals token.owner = some token.incarnation := by
  simp [tokenUsable, and_assoc]

/-- A usable family has an unrevoked row whose credential is usable. -/
theorem familyUsable_iff {s : State} {id : Nat} :
    familyUsable s id = true ↔
      ∃ row ∈ s.families, row.id = id ∧ row.revoked = false ∧
        tokenUsable s.core row.token = true := by
  simp [familyUsable, and_assoc]

/-- A usable session has a row whose credential is usable. -/
theorem sessionUsable_iff {s : State} {id : Nat} :
    sessionUsable s id = true ↔
      ∃ row ∈ s.sessions, row.id = id ∧ tokenUsable s.core row.token = true := by
  simp [sessionUsable]

/-- An admitted request rides on a usable row: a bearer on a usable
credential, a refreshed bearer on a usable family, a session request on a
usable session. -/
theorem admits_usable {s : State} {ask : Ask} (admitted : admits s ask = true) :
    match ask.credential with
    | .bearer id => tokenUsable s.core id = true
    | .refreshed id => familyUsable s id = true
    | .session id => sessionUsable s id = true := by
  unfold admits at admitted
  cases decided : admit s ask with
  | error why => simp [decided] at admitted
  | ok grant =>
    obtain ⟨resolved, through, gated⟩ := admit_sound decided
    obtain ⟨token, _, found, unrevoked, current, _⟩ := Gate.gate_sound gated
    have named : token.id = resolved := by
      have := List.find?_some found
      simp only [Ask.request] at this
      exact of_decide_eq_true this
    have usable : tokenUsable s.core resolved = true :=
      tokenUsable_iff.mpr ⟨token, List.mem_of_find?_eq_some found, named, unrevoked, current⟩
    cases kind : ask.credential with
    | bearer id =>
      simp only [kind, backing, Option.some.injEq] at through
      exact through ▸ usable
    | refreshed id =>
      simp only [kind, backing] at through
      cases held : familyOf s id with
      | none => simp [held] at through
      | some row =>
        simp only [held] at through
        split at through
        · contradiction
        · next live =>
          simp only [Option.some.injEq] at through
          exact familyUsable_iff.mpr ⟨row, List.mem_of_find?_eq_some held,
            by simpa using List.find?_some held, by simpa using live, through ▸ usable⟩
    | session id =>
      simp only [kind, backing] at through
      cases held : sessionOf s id with
      | none => simp [held] at through
      | some row =>
        simp only [held, Option.map_some, Option.some.injEq] at through
        exact sessionUsable_iff.mpr ⟨row, List.mem_of_find?_eq_some held,
          by simpa using List.find?_some held, through ▸ usable⟩

/-! ## Credentials record issued incarnations -/

/-- No credential records an incarnation newer than the incarnation counter. -/
def Fresh (core : Gate.State) : Prop :=
  ∀ token ∈ core.tokens, token.incarnation ≤ core.minted

/-- A core step keeps credentials' incarnations within the counter. -/
theorem fresh_applyCore {core : Gate.State} (inv : Gate.Inv core) (fresh : Fresh core)
    (ce : CoreEvent) : Fresh (applyCore tm core ce) := by
  cases ce with
  | move scope parent =>
    obtain ⟨_, minted, _, tokens, _⟩ := Reparent.move_fields core scope parent
    intro token mem
    simp only [applyCore, tokens] at mem
    simp only [applyCore, minted]
    exact fresh token mem
  | gate e =>
    intro token mem
    cases e with
    | createPrincipal id => exact Nat.le_succ_of_le (fresh token mem)
    | issueToken id owner scope perms =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact fresh token old
      · subst new
        cases current : core.principals owner with
        | none => simp [applyCore, Gate.apply]
        | some incarnation => simpa [applyCore, Gate.apply] using inv.principalsFresh owner _ current
    | revokeToken id =>
      simp only [applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      have := fresh old held
      split <;> exact this
    | pruneToken id => exact fresh token (List.mem_filter.mp mem).1
    | purgeOrg org clock => exact fresh token (List.mem_filter.mp mem).1
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem ⊢
      split at mem <;> exact fresh token mem
    | deletePrincipal id => exact fresh token mem
    | grant principal scope role => exact fresh token mem
    | revoke principal scope => exact fresh token mem
    | createOrg org scope => exact fresh token mem
    | softDeleteOrg org clock => exact fresh token mem
    | restoreOrg org => exact fresh token mem

/-- An allowed chain of core steps keeps credentials' incarnations within the
counter. -/
theorem fresh_fold {core : Gate.State} {events : List CoreEvent} (inv : CoreInv core)
    (fresh : Fresh core) (chain : Chain tm core events) :
    Fresh (events.foldl (applyCore tm) core) := by
  induction events generalizing core with
  | nil => exact fresh
  | cons first rest ih =>
    obtain ⟨allowed, later⟩ := chain
    refine ih (inv.step (tm := tm) ?_) (fresh_applyCore inv.gate fresh first) later
    cases first with
    | gate e => exact .inl ⟨e, allowed, rfl⟩
    | move scope parent => exact .inr ⟨scope, parent, allowed, rfl⟩

/-- A step keeps credentials' incarnations within the counter. -/
theorem Fresh.step {s t : State} (inv : Inv s) (fresh : Fresh s.core) (step : Step tm s t) :
    Fresh t.core := by
  obtain ⟨e, allowed, rfl⟩ := step
  exact fresh_fold inv.core fresh (core_chain inv.issued allowed)

/-- Along every run credentials' incarnations stay within the counter. -/
theorem Fresh.reach {s t : State} (inv : Inv s) (fresh : Fresh s.core) (run : Star (Step tm) s t) :
    Fresh t.core := by
  have both : Inv t ∧ Fresh t.core :=
    Star.invariant (inv := fun u => Inv u ∧ Fresh u.core) (step := Step tm)
      (fun _ _ held step => ⟨held.1.step step, held.2.step held.1 step⟩) run ⟨inv, fresh⟩
  exact both.2

/-! ## Usable rows never come back -/

/-- An unrevoked credential row after a core step was a row before it, or the
step issued its identifier. -/
theorem unrevoked_applyCore {core : Gate.State} {ce : CoreEvent} {token : Gate.Token}
    (mem : token ∈ (applyCore tm core ce).tokens) (unrevoked : token.revoked = false) :
    token ∈ core.tokens ∨
      ∃ owner scope perms, ce = .gate (.issueToken token.id owner scope perms) := by
  cases ce with
  | move scope parent =>
    obtain ⟨_, _, _, tokens, _⟩ := Reparent.move_fields core scope parent
    simp only [applyCore, tokens] at mem
    exact .inl mem
  | gate e =>
    cases e with
    | issueToken id owner scope perms =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl old
      · subst new
        exact .inr ⟨owner, scope, perms, rfl⟩
    | revokeToken id =>
      simp only [applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      split at unrevoked
      · simp at unrevoked
      · next other =>
        simp only [other, ite_false]
        exact .inl held
    | pruneToken id => exact .inl (List.mem_filter.mp mem).1
    | purgeOrg org clock => exact .inl (List.mem_filter.mp mem).1
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem
      split at mem <;> exact .inl mem
    | createPrincipal id => exact .inl mem
    | deletePrincipal id => exact .inl mem
    | grant principal scope role => exact .inl mem
    | revoke principal scope => exact .inl mem
    | createOrg org scope => exact .inl mem
    | softDeleteOrg org clock => exact .inl mem
    | restoreOrg org => exact .inl mem

/-- An unrevoked credential row after a list of core steps was a row before
them, or one of them issued its identifier. -/
theorem unrevoked_fold {core : Gate.State} {events : List CoreEvent} {token : Gate.Token}
    (mem : token ∈ (events.foldl (applyCore tm) core).tokens) (unrevoked : token.revoked = false) :
    token ∈ core.tokens ∨
      ∃ owner scope perms, CoreEvent.gate (.issueToken token.id owner scope perms) ∈ events := by
  induction events generalizing core with
  | nil => exact .inl mem
  | cons first rest ih =>
    rcases ih mem with earlier | ⟨owner, scope, perms, later⟩
    · rcases unrevoked_applyCore earlier unrevoked with old | ⟨owner, scope, perms, rfl⟩
      · exact .inl old
      · exact .inr ⟨owner, scope, perms, List.mem_cons_self⟩
    · exact .inr ⟨owner, scope, perms, List.mem_cons_of_mem _ later⟩

/-- A credential usable after a step was usable before it, or the step issued
it. No step makes an existing credential identifier usable again. -/
theorem tokenUsable_step {s : State} {e : Event} (fresh : Fresh s.core) {id : Nat}
    (usable : tokenUsable (apply tm s e).core id = true) :
    tokenUsable s.core id = true ∨ s.issued < id := by
  obtain ⟨token, mem, named, unrevoked, current⟩ := tokenUsable_iff.mp usable
  rcases unrevoked_fold mem unrevoked with old | ⟨owner, scope, perms, issues⟩
  · refine .inl (tokenUsable_iff.mpr ⟨token, old, named, unrevoked, ?_⟩)
    cases before : decide (s.core.principals token.owner = some token.incarnation) with
    | true => simpa using before
    | false =>
      have dead : Gate.Dead s.core token.owner token.incarnation :=
        ⟨fresh token old, by simpa using before⟩
      exact absurd current (dead_fold (events := coreEvents s e) dead).2
  · have := (coreEvents_issue issues).1
    exact .inr (by omega)

/-- A family usable after a step was usable before it, or the step started
it. -/
theorem familyUsable_step {s : State} {e : Event} (inv : Inv s) (bounded : Bounded s)
    (fresh : Fresh s.core) (allowed : Allowed tm s e) {id : Nat}
    (usable : familyUsable (apply tm s e) id = true) :
    familyUsable s id = true ∨ s.issued < id := by
  obtain ⟨row, mem, named, unrevoked, backed⟩ := familyUsable_iff.mp usable
  rcases families_after inv.issued allowed mem with ⟨old, held, sameId, sameToken, stays⟩ | new
  · have live : old.revoked = false := by
      cases was : old.revoked with
      | false => rfl
      | true => rw [stays was] at unrevoked; contradiction
    rcases tokenUsable_step fresh backed with before | issuedNow
    · exact .inl (familyUsable_iff.mpr ⟨old, held, sameId.trans named, live, sameToken ▸ before⟩)
    · have := (bounded old held).2
      omega
  · exact .inr (by omega)

/-- A session row after a transaction is an earlier row or carries an
identifier issued by the transaction. -/
theorem sessions_origin {s : State} {e : Event} {row : Session} (mem : row ∈ sessionsAfter s e) :
    row ∈ s.sessions ∨ s.issued < row.id := by
  cases e with
  | login user =>
    simp only [sessionsAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl old
    · subst new
      exact .inr (by simp)
  | consumeArtifact key =>
    simp only [sessionsAfter] at mem
    split at mem
    · simp only [List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl old
      · subst new
        exact .inr (by simp)
    · exact .inl mem
  | logout session => exact .inl (List.mem_filter.mp mem).1
  | revokeToken id => exact .inl (List.mem_filter.mp mem).1
  | deletePrincipal id => exact .inl (List.mem_filter.mp mem).1
  | _ => exact .inl mem

/-- The credential a session names was issued no later than the session. -/
def SessionsBounded (s : State) : Prop :=
  ∀ row ∈ s.sessions, row.id ≤ s.issued ∧ row.token ≤ s.issued

/-- A new instance has no sessions. -/
theorem SessionsBounded.initial : SessionsBounded State.initial := by
  simp [SessionsBounded, State.initial]

/-- Every transaction keeps sessions and their credentials within the
counter. -/
theorem SessionsBounded.step {s : State} (bounded : SessionsBounded s) (e : Event) :
    SessionsBounded (apply tm s e) := by
  intro row mem
  have old : ∀ earlier ∈ s.sessions,
      earlier.id ≤ s.issued + minted s e ∧ earlier.token ≤ s.issued + minted s e := by
    intro earlier held
    have := bounded earlier held
    exact ⟨by omega, by omega⟩
  change row ∈ sessionsAfter s e at mem
  change row.id ≤ s.issued + minted s e ∧ row.token ≤ s.issued + minted s e
  cases e with
  | login user =>
    simp only [sessionsAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with earlier | new
    · exact old row earlier
    · subst new
      simp [minted]
  | consumeArtifact key =>
    simp only [sessionsAfter] at mem
    split at mem
    · next found =>
      simp only [List.mem_append, List.mem_singleton] at mem
      rcases mem with earlier | new
      · exact old row earlier
      · subst new
        simp [minted, found]
    · exact old row mem
  | logout session => exact old row (List.mem_filter.mp mem).1
  | revokeToken id => exact old row (List.mem_filter.mp mem).1
  | deletePrincipal id => exact old row (List.mem_filter.mp mem).1
  | _ => exact old row mem

/-- A session usable after a step was usable before it, or the step created
it. -/
theorem sessionUsable_step {s : State} {e : Event} (bounded : SessionsBounded s)
    (fresh : Fresh s.core) {id : Nat} (usable : sessionUsable (apply tm s e) id = true) :
    sessionUsable s id = true ∨ s.issued < id := by
  obtain ⟨row, mem, named, backed⟩ := sessionUsable_iff.mp usable
  rcases sessions_origin mem with old | new
  · rcases tokenUsable_step fresh backed with before | issuedNow
    · exact .inl (sessionUsable_iff.mpr ⟨row, old, named, before⟩)
    · have := (bounded row old).2
      omega
  · exact .inr (named ▸ new)

/-- A device grant open after a step was open before it, or the step started
it. -/
theorem deviceOpen_step {s : State} {e : Event} {code : Nat}
    (open_ : deviceOpen (apply tm s e) code = true) :
    deviceOpen s code = true ∨ s.issued < code := by
  simp only [deviceOpen, List.any_eq_true, decide_eq_true_eq] at open_ ⊢
  obtain ⟨row, mem, named⟩ := open_
  change row ∈ devicesAfter s e at mem
  cases e with
  | startDevice =>
    simp only [devicesAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl ⟨row, old, named⟩
    · subst new
      exact .inr (by simp at named; omega)
  | approveDevice target approver =>
    simp only [devicesAfter, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    refine .inl ⟨old, held, ?_⟩
    split at named <;> exact named
  | deliverDevice target scope perms => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | cancelDevice target => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | deletePrincipal id => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | _ => exact .inl ⟨row, mem, named⟩

/-- An artifact open after a step was open before it, or the step issued
it. -/
theorem artifactOpen_step {s : State} {e : Event} {key : Nat}
    (open_ : artifactOpen (apply tm s e) key = true) :
    artifactOpen s key = true ∨ s.issued < key := by
  simp only [artifactOpen, List.any_eq_true, decide_eq_true_eq] at open_ ⊢
  obtain ⟨row, mem, named⟩ := open_
  change row ∈ artifactsAfter s e at mem
  cases e with
  | issueArtifact principal invite =>
    simp only [artifactsAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl ⟨row, old, named⟩
    · subst new
      exact .inr (by simp at named; omega)
  | consumeArtifact target => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | dropArtifact target => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | deletePrincipal id => exact .inl ⟨row, (List.mem_filter.mp mem).1, named⟩
  | _ => exact .inl ⟨row, mem, named⟩

/-! ## Open rows name live principals -/

/-- A principal's incarnation survives every allowed core step except its own
deletion. -/
theorem current_applyCore {core : Gate.State} {ce : CoreEvent} (allowed : CoreAllowed core ce)
    {principal incarnation : Nat} (current : core.principals principal = some incarnation)
    (kept : ce ≠ .gate (.deletePrincipal principal)) :
    (applyCore tm core ce).principals principal = some incarnation := by
  cases ce with
  | move scope parent =>
    obtain ⟨principals, _⟩ := Reparent.move_fields core scope parent
    simp only [applyCore, principals]
    exact current
  | gate e =>
    cases e with
    | createPrincipal id =>
      have other : principal ≠ id := fun same => by
        simp only [CoreAllowed, Gate.Allowed] at allowed
        rw [same, allowed] at current
        contradiction
      simpa [applyCore, Gate.apply, Map.set_other _ _ other] using current
    | deletePrincipal id =>
      have other : principal ≠ id := fun same => kept (by rw [same])
      simpa [applyCore, Gate.apply, Map.erase_other _ other] using current
    | addScope scope parent =>
      simp only [applyCore, Gate.apply]
      split <;> exact current
    | grant p scope role => exact current
    | revoke p scope => exact current
    | issueToken id owner scope perms => exact current
    | revokeToken id => exact current
    | pruneToken id => exact current
    | createOrg org scope => exact current
    | softDeleteOrg org clock => exact current
    | restoreOrg org => exact current
    | purgeOrg org clock => exact current

/-- A principal's incarnation survives an allowed chain of core steps that
does not delete it. -/
theorem current_fold {core : Gate.State} {events : List CoreEvent} (chain : Chain tm core events)
    {principal incarnation : Nat} (current : core.principals principal = some incarnation)
    (kept : CoreEvent.gate (.deletePrincipal principal) ∉ events) :
    (events.foldl (applyCore tm) core).principals principal = some incarnation := by
  induction events generalizing core with
  | nil => exact current
  | cons first rest ih =>
    obtain ⟨allowed, later⟩ := chain
    exact ih later
      (current_applyCore allowed current fun same => kept (same ▸ List.mem_cons_self))
      fun mem => kept (List.mem_cons_of_mem _ mem)

/-- Only the deletion of a principal contains the core step that deletes
it. -/
theorem coreEvents_delete {s : State} {e : Event} {principal : Nat}
    (mem : CoreEvent.gate (.deletePrincipal principal) ∈ coreEvents s e) :
    e = .deletePrincipal principal := by
  cases e with
  | deletePrincipal id =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq,
      Gate.Event.deletePrincipal.injEq] at mem
    rw [mem]
  | revokeFamily family =>
    simp only [coreEvents, revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | logout session =>
    simp only [coreEvents, revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | deliverDevice code scope perms =>
    simp only [coreEvents] at mem
    repeat' split at mem
    all_goals simp at mem
  | consumeArtifact key =>
    simp only [coreEvents] at mem
    repeat' split at mem
    all_goals simp at mem
  | _ => simp [coreEvents] at mem

/-- A principal current before a transaction that does not delete it is
current after it, with the same incarnation. -/
theorem current_step {s : State} {e : Event} (inv : Inv s) (allowed : Allowed tm s e)
    {principal incarnation : Nat} (current : s.core.principals principal = some incarnation)
    (kept : e ≠ .deletePrincipal principal) :
    (apply tm s e).core.principals principal = some incarnation :=
  current_fold (core_chain inv.issued allowed) current fun mem => kept (coreEvents_delete mem)

/-- Every approved device grant names its approver's current incarnation,
and every artifact names the current incarnation of the principal it is
for. -/
structure Attached (s : State) : Prop where
  /-- An approved grant's approver is live, with the incarnation that
  approved. -/
  devices : ∀ row ∈ s.devices, ∀ approver incarnation,
    row.approver = some (approver, incarnation) →
      s.core.principals approver = some incarnation
  /-- An artifact's principal is live, with the incarnation it was issued
  to. -/
  artifacts : ∀ row ∈ s.artifacts, s.core.principals row.principal = some row.incarnation

/-- A new instance has no device grants and no artifacts. -/
theorem Attached.initial : Attached State.initial :=
  ⟨by simp [State.initial], by simp [State.initial]⟩

/-- Every step keeps open rows attached to live principals: the step that
deletes a principal removes the grants it approved and the artifacts issued
to it. -/
theorem Attached.step {s t : State} (inv : Inv s) (attached : Attached s) (step : Step tm s t) :
    Attached t := by
  obtain ⟨e, allowed, rfl⟩ := step
  refine ⟨fun row mem approver incarnation approved => ?_, fun row mem => ?_⟩
  · change row ∈ devicesAfter s e at mem
    have before : s.core.principals approver = some incarnation := by
      rcases devices_after allowed mem with old | none_ | ⟨a, i, named, current⟩
      · exact attached.devices row old approver incarnation approved
      · rw [none_] at approved
        contradiction
      · rw [named] at approved
        cases approved
        exact current
    refine current_step inv allowed before fun deletes => ?_
    subst deletes
    have survived := (List.mem_filter.mp mem).2
    simp [approved] at survived
  · change row ∈ artifactsAfter s e at mem
    have before : s.core.principals row.principal = some row.incarnation := by
      rcases artifacts_after allowed mem with old | current
      · exact attached.artifacts row old
      · exact current
    refine current_step inv allowed before fun deletes => ?_
    subst deletes
    have survived := (List.mem_filter.mp mem).2
    simp at survived

/-- Open rows stay attached to live principals along every run. -/
theorem Attached.reach {s t : State} (inv : Inv s) (attached : Attached s)
    (run : Star (Step tm) s t) : Attached t := by
  have both : Inv t ∧ Attached t :=
    Star.invariant (inv := fun u => Inv u ∧ Attached u) (step := Step tm)
      (fun _ _ held step => ⟨held.1.step step, held.2.step held.1 step⟩) run ⟨inv, attached⟩
  exact both.2

end Hub.Iam.Identity
