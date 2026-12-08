import Hub.Iam.IdentityInvariant
import Hub.Iam.Identifiers

/-!
# Revocation, deletion, and soft delete across every credential kind

`Hub.Iam.Identity` is the one machine over every identity table.
`Hub.Iam.IdentityInvariant` proves that last-owner protection and the gate's
soundness hold of it together. This module proves the three properties that
are about what a step does to rows of *other* tables in the same transaction,
and that it stays done.

## What is proved

**Revoking a refresh family is final for the family and for its credential.**
`revokeFamily` marks the family revoked and revokes the credential that backs
it in one step. From that state on, in every reachable state, no request is
admitted through the family, and no request is admitted through the backing
credential by any route: not the bearer already minted from it, not a session
that shares it (`family_revocation_final`). Marking the family alone leaves
every outstanding bearer valid until it expires
(`family_only_revoke_leaves_bearer`).

Finality rests on identifiers never being issued twice: a revoked credential
stays revoked or is pruned, and its identifier is never given to a new
credential (`revoked_step`). `reissued_id_admits_old_bearer` shows what
the weaker rule `Hub.Iam.Gate.mayReuse` permits when an identifier is reused.

**Deleting a principal ends everything it holds.** After `deletePrincipal`,
and in every later state: its incarnation is dead, so every credential issued
to it is refused, whichever kind of request names it; it has no session; no
device grant it approved can be delivered; no artifact issued to it can be
consumed (`deleted_principal_ends_everything`). A principal created later
under the same numeric identifier inherits none of them, because each row
records the incarnation it was made for.

**A soft-deleted organization authorizes nothing.** No request on a scope of
an organization that is not active is admitted through any credential kind
(`inactive_org_denies_every_kind`), and no invitation into such a scope can be
accepted (`inactive_org_takes_no_invitation`).

## Theorems

* `revokedIn_applyCore`, `revokedIn_fold`: a core step that does not issue an
  identifier leaves its credentials revoked.
* `revoked_step`, `revoked_run`: a revoked credential stays revoked, or
  absent, in every later state.
* `revoked_denies`: no request resolving to a revoked credential is admitted.
* `families_after`: where the rows of the family table come from.
* `Bounded.initial`, `Bounded.step`, `Bounded.reach`: no family, and no
  credential a family names, is newer than the identifier counter.
* `familyDead_step`, `familyDead_run`: a revoked family stays revoked or
  absent.
* `revokeFamily_revokes_both`: the step revokes the family and its credential
  together.
* `revokeToken_revokes`: revoking a credential leaves it revoked.
* `family_revocation_final`: after a family is revoked, no later state admits
  through it or through its credential.
* `dead_fold`: a dead incarnation stays dead across core steps.
* `sessions_after`, `devices_after`, `artifacts_after`: a new session, device
  approval, or artifact names the current incarnation of a live principal.
* `gone_after_delete`, `gone_step`, `gone_run`: deletion leaves nothing of the
  principal, and nothing comes back.
* `gone_denies`: a credential of a deleted principal is refused through every
  credential kind.
* `gone_no_delivery`, `gone_no_consumption`: a deleted principal's device
  approvals and artifacts cannot be used.
* `deleted_principal_ends_everything`: the four together, after any run.
* `inactive_org_denies_every_kind`: nothing inside an organization that is
  not active is authorized.
* `inactive_org_takes_no_invitation`: an invitation into such an organization
  cannot be accepted.
* `reissued_id_admits_old_bearer`: with reusable identifiers, a bearer of a
  pruned credential is admitted with another principal's authority; the
  identity machine refuses it.
* `family_only_revoke_leaves_bearer`: revoking the family row alone leaves its
  bearer admitted.
* `familyDead_denies`: a dead family admits nothing, as a bearer or as a
  refreshed credential.
-/

namespace Hub.Iam.Identity

open Hub.Iam.Gate (Membership Token)

variable {tm : Timing}

/-! ## A revoked credential stays revoked -/

/-- Every credential row with this identifier is revoked. -/
def RevokedIn (core : Gate.State) (id : Nat) : Prop :=
  ∀ token ∈ core.tokens, token.id = id → token.revoked = true

/-- A credential identifier that has been issued and whose every row is
revoked. A pruned credential satisfies it with no row at all. -/
def Revoked (s : State) (id : Nat) : Prop :=
  id ≤ s.issued ∧ RevokedIn s.core id

/-- A core step that does not issue the identifier leaves it revoked. -/
theorem revokedIn_applyCore {core : Gate.State} {ce : CoreEvent} {id : Nat}
    (revoked : RevokedIn core id)
    (notIssued : ∀ owner scope perms, ce ≠ .gate (.issueToken id owner scope perms)) :
    RevokedIn (applyCore tm core ce) id := by
  intro token mem named
  cases ce with
  | move scope parent =>
    simp only [applyCore, (Reparent.move_fields core scope parent).2.2.2.1] at mem
    exact revoked token mem named
  | gate g =>
    cases g with
    | issueToken other owner scope perms =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact revoked token old named
      · subst new
        exact absurd (by simp only at named; rw [named]) (notIssued owner scope perms)
    | revokeToken other =>
      simp only [applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      by_cases hit : old.id = other
      · simp [hit]
      · simp only [hit, ite_false] at named ⊢
        exact revoked old held named
    | pruneToken other => exact revoked token (List.mem_filter.mp mem).1 named
    | purgeOrg org clock => exact revoked token (List.mem_filter.mp mem).1 named
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem
      split at mem <;> exact revoked token mem named
    | createPrincipal other => exact revoked token mem named
    | deletePrincipal other => exact revoked token mem named
    | grant principal scope role => exact revoked token mem named
    | revoke principal scope => exact revoked token mem named
    | createOrg org scope => exact revoked token mem named
    | softDeleteOrg org clock => exact revoked token mem named
    | restoreOrg org => exact revoked token mem named

/-- Core steps none of which issues the identifier leave it revoked. -/
theorem revokedIn_fold {core : Gate.State} {events : List CoreEvent} {id : Nat}
    (revoked : RevokedIn core id)
    (notIssued : ∀ owner scope perms,
      CoreEvent.gate (.issueToken id owner scope perms) ∉ events) :
    RevokedIn (events.foldl (applyCore tm) core) id := by
  induction events generalizing core with
  | nil => exact revoked
  | cons first rest ih =>
    refine ih (revokedIn_applyCore revoked fun owner scope perms same => ?_)
      fun owner scope perms mem => notIssued owner scope perms (List.mem_cons_of_mem _ mem)
    exact notIssued owner scope perms (same ▸ List.mem_cons_self)

/-- A revoked credential stays revoked across every transaction: nothing
clears the flag, and no new credential takes the identifier. -/
theorem revoked_step {s : State} {id : Nat} (revoked : Revoked s id) (e : Event) :
    Revoked (apply tm s e) id := by
  refine ⟨Nat.le_trans revoked.1 (Nat.le_add_right _ _), revokedIn_fold revoked.2 ?_⟩
  intro owner scope perms mem
  have ⟨named, _⟩ := coreEvents_issue mem
  have := revoked.1
  omega

/-- A revoked credential stays revoked in every later state. -/
theorem revoked_run {s t : State} {id : Nat} (run : Star (Step tm) s t) (revoked : Revoked s id) :
    Revoked t id := by
  induction run with
  | refl => exact revoked
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact revoked_step ih e

/-- No request that resolves to a revoked credential is admitted, whatever
kind of credential it presents. -/
theorem revoked_denies {s : State} {id : Nat} (revoked : Revoked s id) {ask : Ask}
    (resolved : backing s ask.credential = some id) : admits s ask = false := by
  cases decided : admit s ask with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨other, same, passed⟩ := admit_sound decided
    rw [resolved] at same
    cases same
    obtain ⟨token, _, found, live, _⟩ := Gate.gate_sound passed
    have matched := List.find?_some found
    have named : token.id = id := of_decide_eq_true matched
    rw [revoked.2 token (List.mem_of_find?_eq_some found) named] at live
    contradiction

/-! ## Families -/

/-- No family, and no credential a family names, is newer than the identifier
counter. -/
def Bounded (s : State) : Prop :=
  ∀ row ∈ s.families, row.id ≤ s.issued ∧ row.token ≤ s.issued

/-- A family row after a transaction is an earlier row, possibly now revoked,
or a new one whose identifier is newer than every identifier issued before
and whose credential is within the new counter. -/
theorem families_after {s : State} {e : Event} (issued : TokensIssued s)
    (allowed : Allowed tm s e) {row : Family} (mem : row ∈ familiesAfter s e) :
    (∃ old ∈ s.families, old.id = row.id ∧ old.token = row.token ∧
        (old.revoked = true → row.revoked = true)) ∨
      (s.issued < row.id ∧ row.id ≤ s.issued + minted s e ∧
        row.token ≤ s.issued + minted s e) := by
  have revoked : ∀ hit : Family → Bool, row ∈ revokeWhere hit s.families →
      ∃ old ∈ s.families, old.id = row.id ∧ old.token = row.token ∧
        (old.revoked = true → row.revoked = true) := by
    intro hit within
    simp only [revokeWhere, List.mem_map] at within
    obtain ⟨old, held, rfl⟩ := within
    refine ⟨old, held, ?_⟩
    split <;> simp
  cases e with
  | startFamily token =>
    simp only [familiesAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl ⟨row, old, rfl, rfl, id⟩
    · obtain ⟨backing, held, named, _⟩ := allowed
      have bound := issued.2 backing held
      subst new
      simp only [minted]
      exact .inr ⟨Nat.lt_succ_self _, Nat.le_refl _, by omega⟩
  | deliverDevice code scope perms =>
    simp only [familiesAfter] at mem
    split at mem
    · simp only [List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl ⟨row, old, rfl, rfl, id⟩
      · subst new
        simp only [minted]
        exact .inr ⟨by omega, Nat.le_refl _, by omega⟩
    · exact .inl ⟨row, mem, rfl, rfl, id⟩
  | revokeFamily family => exact .inl (revoked _ mem)
  | revokeToken token => exact .inl (revoked _ mem)
  | deletePrincipal principal => exact .inl (revoked _ mem)
  | pruneFamily family => exact .inl ⟨row, (List.mem_filter.mp mem).1, rfl, rfl, id⟩
  | _ => exact .inl ⟨row, mem, rfl, rfl, id⟩

/-- A new instance has no families. -/
theorem Bounded.initial : Bounded State.initial := by
  intro row mem
  simp [State.initial] at mem

/-- Every step keeps families within the counter. -/
theorem Bounded.step {s t : State} (bounded : Bounded s) (issued : TokensIssued s)
    (step : Step tm s t) : Bounded t := by
  obtain ⟨e, allowed, rfl⟩ := step
  intro row mem
  rcases families_after issued allowed mem with ⟨old, held, named, backed, _⟩ | ⟨_, fresh, backed⟩
  · have ⟨first, second⟩ := bounded old held
    simp only [apply]
    omega
  · exact ⟨fresh, backed⟩

/-- Families stay within the counter in every reachable state. -/
theorem Bounded.reach {s t : State} (inv : Inv s) (bounded : Bounded s)
    (run : Star (Step tm) s t) : Bounded t := by
  induction run with
  | refl => exact bounded
  | tail earlier step ih => exact ih.step (Inv.reach inv earlier).issued step

/-- A family identifier that has been issued and whose every row is revoked.
A pruned family satisfies it with no row. -/
def FamilyDead (s : State) (family : Nat) : Prop :=
  family ≤ s.issued ∧ ∀ row ∈ s.families, row.id = family → row.revoked = true

/-- A revoked family stays revoked, or absent, across every step. -/
theorem familyDead_step {s t : State} {family : Nat} (dead : FamilyDead s family)
    (issued : TokensIssued s) (step : Step tm s t) : FamilyDead t family := by
  obtain ⟨e, allowed, rfl⟩ := step
  refine ⟨Nat.le_trans dead.1 (Nat.le_add_right _ _), fun row mem named => ?_⟩
  rcases families_after issued allowed mem with ⟨old, held, same, _, stays⟩ | ⟨newer, _, _⟩
  · exact stays (dead.2 old held (same.trans named))
  · have := dead.1
    omega

/-- A revoked family stays revoked in every later state. -/
theorem familyDead_run {s t : State} {family : Nat} (inv : Inv s) (run : Star (Step tm) s t)
    (dead : FamilyDead s family) : FamilyDead t family := by
  induction run with
  | refl => exact dead
  | tail earlier step ih => exact familyDead_step ih (Inv.reach inv earlier).issued step

/-- No request is admitted through a revoked family. -/
theorem familyDead_denies {s : State} {family : Nat} (dead : FamilyDead s family) {ask : Ask}
    (through : ask.credential = .refreshed family) : admits s ask = false := by
  have unresolved : backing s ask.credential = none := by
    rw [through]
    simp only [backing]
    cases found : familyOf s family with
    | none => rfl
    | some row =>
      have named : row.id = family := by simpa using List.find?_some found
      simp [dead.2 row (List.mem_of_find?_eq_some found) named]
  simp [admits, admit, unresolved]

/-- Revoking a credential leaves it revoked. -/
theorem revokeToken_revokes {s : State} {id : Nat} (issued : TokensIssued s)
    (allowed : Allowed tm s (.revokeToken id)) : Revoked (apply tm s (.revokeToken id)) id := by
  obtain ⟨token, held, named⟩ := allowed
  refine ⟨named ▸ issued.2 token held, fun row mem same => ?_⟩
  simp only [apply, coreAfter, coreEvents, List.foldl, applyCore, Gate.apply, List.mem_map] at mem
  obtain ⟨old, _, rfl⟩ := mem
  by_cases hit : old.id = id
  · simp [hit]
  · simp only [hit, ite_false] at same

/-- Revoking a refresh family revokes the family and the credential that
backs it in the same step. -/
theorem revokeFamily_revokes_both {s : State} (bounded : Bounded s) {family : Nat} {row : Family}
    (found : familyOf s family = some row) :
    FamilyDead (apply tm s (.revokeFamily family)) family ∧
      Revoked (apply tm s (.revokeFamily family)) row.token := by
  have held := List.mem_of_find?_eq_some found
  have named : row.id = family := by simpa using List.find?_some found
  have ⟨issuedFamily, issuedToken⟩ := bounded row held
  refine ⟨⟨by simp only [apply]; omega, fun other mem same => ?_⟩,
    ⟨by simp only [apply]; omega, fun token mem same => ?_⟩⟩
  · simp only [apply, familiesAfter, revokeWhere, List.mem_map] at mem
    obtain ⟨old, _, rfl⟩ := mem
    by_cases hit : old.id = family
    · simp [hit]
    · simp only [hit, decide_false, Bool.false_eq_true, ite_false] at same
  · simp only [apply, coreAfter, coreEvents, found, revoking] at mem
    split at mem
    · simp only [List.foldl, applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, _, rfl⟩ := mem
      by_cases hit : old.id = row.token
      · simp [hit]
      · simp only [hit, ite_false] at same
    · next absent =>
      simp only [List.foldl] at mem
      have none : Gate.tokenOf s.core row.token = none := by
        cases looked : Gate.tokenOf s.core row.token with
        | none => rfl
        | some other => simp [looked] at absent
      have differs := List.find?_eq_none.mp none token mem
      simp [same] at differs

/-- Revoking a refresh family is final for the family and for its credential.
In every state reachable after the step, no request is admitted through the
family, and no request that resolves to the backing credential is admitted:
not a bearer minted from it before the revocation, and not a session that
shares it. -/
theorem family_revocation_final {s t : State} (inv : Inv s) (bounded : Bounded s) {family : Nat}
    {row : Family} (found : familyOf s family = some row)
    (later : Star (Step tm) (apply tm s (.revokeFamily family)) t) (ask : Ask)
    (through : ask.credential = .refreshed family ∨
      backing t ask.credential = some row.token) : admits t ask = false := by
  have allowed : Allowed tm s (.revokeFamily family) := by simp [Allowed, found]
  have after : Inv (apply tm s (.revokeFamily family)) := inv.step ⟨_, allowed, rfl⟩
  have ⟨dead, revoked⟩ := revokeFamily_revokes_both (tm := tm) bounded found
  rcases through with viaFamily | viaToken
  · exact familyDead_denies (familyDead_run after later dead) viaFamily
  · exact revoked_denies (revoked_run later revoked) viaToken

/-! ## Deleting a principal -/

/-- A dead incarnation stays dead across core steps. -/
theorem dead_fold {core : Gate.State} {events : List CoreEvent} {owner incarnation : Nat}
    (dead : Gate.Dead core owner incarnation) :
    Gate.Dead (events.foldl (applyCore tm) core) owner incarnation := by
  induction events generalizing core with
  | nil => exact dead
  | cons first rest ih =>
    refine ih ?_
    cases first with
    | gate g => exact Gate.dead_step dead
    | move scope parent =>
      obtain ⟨principals, minted, _, _, _⟩ := Reparent.move_fields core scope parent
      exact ⟨by simp only [applyCore, minted]; exact dead.1,
        by simp only [applyCore, principals]; exact dead.2⟩

/-- A session after a transaction is an earlier session or a new one for the
current incarnation of a live user. -/
theorem sessions_after {s : State} {e : Event} (allowed : Allowed tm s e) {row : Session}
    (mem : row ∈ sessionsAfter s e) :
    row ∈ s.sessions ∨ s.core.principals row.user = some row.incarnation := by
  cases e with
  | login user =>
    simp only [sessionsAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl old
    · subst new
      cases current : s.core.principals user with
      | none => simp [Allowed, current] at allowed
      | some incarnation => exact .inr (by simp [incarnationOf, current])
  | consumeArtifact key =>
    simp only [sessionsAfter] at mem
    split at mem
    · next key_ principal incarnation found =>
      simp only [List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl old
      · subst new
        simp only [Allowed, consumable, found, Bool.and_eq_true, decide_eq_true_eq] at allowed
        exact .inr (by simp [incarnationOf, allowed.1])
    · exact .inl mem
  | logout session => exact .inl (List.mem_filter.mp mem).1
  | revokeToken id => exact .inl (List.mem_filter.mp mem).1
  | deletePrincipal id => exact .inl (List.mem_filter.mp mem).1
  | _ => exact .inl mem

/-- A device grant after a transaction is an earlier one, or is unapproved, or
was approved by the current incarnation of a live principal. -/
theorem devices_after {s : State} {e : Event} (allowed : Allowed tm s e) {row : Device}
    (mem : row ∈ devicesAfter s e) :
    row ∈ s.devices ∨ row.approver = none ∨
      ∃ approver incarnation, row.approver = some (approver, incarnation) ∧
        s.core.principals approver = some incarnation := by
  cases e with
  | startDevice =>
    simp only [devicesAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl old
    · exact .inr (.inl (by rw [new]))
  | approveDevice code approver =>
    simp only [devicesAfter, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.code = code
    · cases current : s.core.principals approver with
      | none => simp [Allowed, current] at allowed
      | some incarnation =>
        exact .inr (.inr ⟨approver, incarnation, by simp [hit, incarnationOf, current], current⟩)
    · simp only [hit, ite_false]
      exact .inl held
  | deliverDevice code scope perms => exact .inl (List.mem_filter.mp mem).1
  | cancelDevice code => exact .inl (List.mem_filter.mp mem).1
  | deletePrincipal id => exact .inl (List.mem_filter.mp mem).1
  | _ => exact .inl mem

/-- An artifact after a transaction is an earlier one or a new one for the
current incarnation of a live principal. -/
theorem artifacts_after {s : State} {e : Event} (allowed : Allowed tm s e) {row : Artifact}
    (mem : row ∈ artifactsAfter s e) :
    row ∈ s.artifacts ∨ s.core.principals row.principal = some row.incarnation := by
  cases e with
  | issueArtifact principal invite =>
    simp only [artifactsAfter, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl old
    · subst new
      cases current : s.core.principals principal with
      | none => simp [Allowed, current] at allowed
      | some incarnation => exact .inr (by simp [incarnationOf, current])
  | consumeArtifact key => exact .inl (List.mem_filter.mp mem).1
  | dropArtifact key => exact .inl (List.mem_filter.mp mem).1
  | deletePrincipal id => exact .inl (List.mem_filter.mp mem).1
  | _ => exact .inl mem

/-- Nothing of an incarnation of a principal is left: the incarnation is not
current, and no session, device approval, or artifact names it. -/
structure Gone (s : State) (id incarnation : Nat) : Prop where
  /-- The incarnation was issued and is not the principal's current one. -/
  dead : Gate.Dead s.core id incarnation
  /-- No session is for it. -/
  sessions : ∀ row ∈ s.sessions, row.user = id → row.incarnation ≠ incarnation
  /-- No device grant was approved by it. -/
  devices : ∀ row ∈ s.devices, row.approver ≠ some (id, incarnation)
  /-- No artifact names it. -/
  artifacts : ∀ row ∈ s.artifacts, row.principal = id → row.incarnation ≠ incarnation

/-- Deleting a principal leaves nothing of its incarnation. -/
theorem gone_after_delete {s : State} (inv : Inv s) {id incarnation : Nat}
    (current : s.core.principals id = some incarnation) :
    Gone (apply tm s (.deletePrincipal id)) id incarnation := by
  refine ⟨Gate.deleted_principal_dead (tm := tm) inv.core.gate current, ?_, ?_, ?_⟩
  · intro row mem named
    simp only [apply, sessionsAfter, List.mem_filter, decide_eq_true_eq] at mem
    exact absurd named mem.2
  · intro row mem approved
    simp only [apply, devicesAfter, List.mem_filter] at mem
    simp [approved] at mem
  · intro row mem named
    simp only [apply, artifactsAfter, List.mem_filter, decide_eq_true_eq] at mem
    exact absurd named mem.2

/-- Nothing of a deleted incarnation comes back: every new row records the
current incarnation of a live principal, and a dead incarnation is never
current again. -/
theorem gone_step {s t : State} {id incarnation : Nat} (gone : Gone s id incarnation)
    (step : Step tm s t) : Gone t id incarnation := by
  obtain ⟨e, allowed, rfl⟩ := step
  have notCurrent := gone.dead.2
  refine ⟨dead_fold gone.dead, ?_, ?_, ?_⟩
  · intro row mem named same
    rcases sessions_after allowed mem with old | fresh
    · exact gone.sessions row old named same
    · exact notCurrent (by rw [← named, ← same]; exact fresh)
  · intro row mem approved
    rcases devices_after allowed mem with old | pending | ⟨approver, by_, shape, fresh⟩
    · exact gone.devices row old approved
    · rw [pending] at approved
      cases approved
    · rw [shape] at approved
      cases approved
      exact notCurrent fresh
  · intro row mem named same
    rcases artifacts_after allowed mem with old | fresh
    · exact gone.artifacts row old named same
    · exact notCurrent (by rw [← named, ← same]; exact fresh)

/-- Nothing of a deleted incarnation comes back in any run. -/
theorem gone_run {s t : State} {id incarnation : Nat} (run : Star (Step tm) s t)
    (gone : Gone s id incarnation) : Gone t id incarnation := by
  induction run with
  | refl => exact gone
  | tail _ step ih => exact gone_step ih step

/-- A credential issued to a deleted incarnation is refused, whichever kind of
request resolves to it: a bearer, a refreshed bearer, or a session. -/
theorem gone_denies {s : State} {id incarnation : Nat} (gone : Gone s id incarnation) {ask : Ask}
    {resolved : Nat} {token : Token} (through : backing s ask.credential = some resolved)
    (found : Gate.tokenOf s.core resolved = some token) (owner : token.owner = id)
    (issuedTo : token.incarnation = incarnation) : admits s ask = false := by
  have refused : Gate.admits s.core (ask.request resolved) = false :=
    Gate.dead_denies (r := ask.request resolved) found (by rw [owner, issuedTo]; exact gone.dead)
  cases decided : admit s ask with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨other, same, passed⟩ := admit_sound decided
    rw [through] at same
    cases same
    simp [Gate.admits, passed] at refused

/-- A device grant approved by a deleted incarnation is never delivered. -/
theorem gone_no_delivery {s : State} {id incarnation : Nat} (gone : Gone s id incarnation)
    {code : Nat} {row : Device} (found : deviceOf s code = some row)
    (approved : row.approver = some (id, incarnation)) (scope : Scope) (perms : List Permission) :
    ¬ Allowed tm s (.deliverDevice code scope perms) :=
  fun _ => gone.devices row (List.mem_of_find?_eq_some found) approved

/-- An artifact issued to a deleted incarnation is never consumed. -/
theorem gone_no_consumption {s : State} {id incarnation : Nat} (gone : Gone s id incarnation)
    {key : Nat} {row : Artifact} (found : artifactOf s key = some row) (named : row.principal = id)
    (issuedTo : row.incarnation = incarnation) : ¬ Allowed tm s (.consumeArtifact key) :=
  fun _ => gone.artifacts row (List.mem_of_find?_eq_some found) named issuedTo

/-- Deleting a principal ends every credential, session, device grant, and
artifact it holds, for good. In every state reachable after the deletion,
whoever has since been created under the same numeric identifier:

* a request that resolves, through any credential kind, to a credential that
  was issued to the deleted incarnation is refused;
* no session exists for the deleted incarnation;
* no device grant approved by it exists, so none is delivered;
* no artifact issued to it exists, so none is consumed. -/
theorem deleted_principal_ends_everything {s t : State} (inv : Inv s) {id incarnation : Nat}
    (current : s.core.principals id = some incarnation)
    (later : Star (Step tm) (apply tm s (.deletePrincipal id)) t) :
    (∀ (ask : Ask) (resolved : Nat) (token : Token),
        backing t ask.credential = some resolved → Gate.tokenOf t.core resolved = some token →
        token.owner = id → token.incarnation = incarnation → admits t ask = false) ∧
      (∀ row ∈ t.sessions, row.user = id → row.incarnation ≠ incarnation) ∧
      (∀ row ∈ t.devices, row.approver ≠ some (id, incarnation)) ∧
      (∀ row ∈ t.artifacts, row.principal = id → row.incarnation ≠ incarnation) := by
  have gone := gone_run later (gone_after_delete (tm := tm) inv current)
  exact ⟨fun ask resolved token through found owner issuedTo =>
    gone_denies gone through found owner issuedTo, gone.sessions, gone.devices, gone.artifacts⟩

/-! ## Soft-deleted organizations -/

/-- Nothing inside an organization that is not active is authorized, through
any credential kind: a bearer, a refreshed bearer, or a session. -/
theorem inactive_org_denies_every_kind {s : State} {ask : Ask} {row : Gate.ScopeRow} {org : Nat}
    (target : Gate.rowOf s.core ask.target = some row) (inside : row.org = some org)
    (inactive : s.core.orgs org ≠ some .active) : admits s ask = false := by
  cases decided : admit s ask with
  | error why => simp [admits, decided]
  | ok grant =>
    obtain ⟨resolved, _, passed⟩ := admit_sound decided
    have refused := Gate.deleted_org_denies (r := ask.request resolved) target inside inactive
    simp [Gate.admits, passed] at refused

/-- An invitation into a scope of an organization that is not active cannot
be accepted: no membership is created there while the organization is
soft-deleted. -/
theorem inactive_org_takes_no_invitation {s : State} {key : Nat} {artifact : Artifact}
    {scope : Scope} {role : Role} {row : Gate.ScopeRow} {org : Nat}
    (found : artifactOf s key = some artifact) (invites : artifact.invite = some (scope, role))
    (target : Gate.rowOf s.core scope = some row) (inside : row.org = some org)
    (inactive : s.core.orgs org ≠ some .active) : ¬ Allowed tm s (.consumeArtifact key) := by
  intro allowed
  have unavailable : Gate.contextOf s.core scope = none := by
    simp [Gate.contextOf, target, inside, inactive]
  simp [Allowed, consumable, found, invites, unavailable] at allowed

/-! ## Why identifiers are never reused, and why the cascade is one step -/

/-- A publish request at the instance on a bearer of credential 1. -/
def publishAsk : Ask :=
  { credential := .bearer 1, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := .instance }

/-- Under the weaker rule of `Hub.Iam.Gate.mayReuse`, where a credential may
be issued under any identifier that has no row: principal 7's credential 1 is
revoked and pruned, and credential 1 is then issued to principal 8, a
maintainer. The gate's own guard refuses that step
(`Hub.Iam.Gate.reissue_refused`). -/
def reissued : Gate.State :=
  Gate.issueReusing Gate.afterPrune 1 8 .instance [.publish]

/-- The same history in the identity machine, where the second credential
takes the next identifier. -/
def renumbered : State :=
  (run Timing.standard State.initial
    [.createPrincipal 7 true, .createPrincipal 8 true, .grant 7 .instance .maintainer,
     .grant 8 .instance .maintainer, .issueToken 7 7 .instance [.publish],
     .revokeToken 1, .pruneToken 1, .issueToken 8 8 .instance [.publish]]).2

/-- Under the weaker rule, a bearer minted from principal 7's revoked and
pruned credential is admitted with principal 8's authority. The identity
machine issues the second credential as number 2, and the old bearer is
refused. -/
theorem reissued_id_admits_old_bearer :
    Gate.admits reissued (publishAsk.request 1) = true ∧
      admits renumbered publishAsk = false ∧
      admits renumbered { publishAsk with credential := .bearer 2 } = true := by
  decide

/-- Principal 7, a maintainer of the instance, holds credential 1 and refresh
family 2 backed by it. -/
def loggedIn : State :=
  (run Timing.standard State.initial
    [.createPrincipal 7 true, .grant 7 .instance .maintainer,
     .issueToken 7 7 .instance [.publish], .startFamily 1]).2

/-- A revocation that marks the family row and leaves its credential alone. -/
def revokeFamilyOnly (s : State) (family : Nat) : State :=
  { s with families := revokeWhere (fun row => decide (row.id = family)) s.families }

/-- Revoking the family row alone stops further rotations and leaves the
bearer already minted admitted until it expires. The specified step refuses
that bearer in the state it commits. -/
theorem family_only_revoke_leaves_bearer :
    admits loggedIn publishAsk = true ∧
      admits (revokeFamilyOnly loggedIn 2) publishAsk = true ∧
      admits (revokeFamilyOnly loggedIn 2) { publishAsk with credential := .refreshed 2 } = false ∧
      admits (apply Timing.standard loggedIn (.revokeFamily 2)) publishAsk = false ∧
      admits (apply Timing.standard loggedIn (.revokeFamily 2))
        { publishAsk with credential := .refreshed 2 } = false := by
  decide

end Hub.Iam.Identity
