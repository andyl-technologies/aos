import Hub.Iam.Gate

/-!
# Credential identifiers are never reissued

A bearer names the credential it was minted from by identifier, and the gate
judges the bearer against whatever row has that identifier now. If a pruned
identifier could be given to a new credential, a bearer of the old one would
be judged against the new owner's row and act with the new owner's authority.

## The rule

`Hub.Iam.Gate` issues a credential only under an identifier larger than every
identifier issued before, and records it as the new high-water mark
(`State.lastToken`). The mark never decreases. An identifier at or below the
mark that has no row is *retired*: no later step gives it a row, so a bearer
naming it is refused for ever.

An implementation with random 128-bit identifiers satisfies the rule's
consequence (no reissue) by the improbability of a collision; one with a
sequence must never reset it and never take an identifier from the caller.

## The weaker rule

`mayReuse` is the guard "the owner is live and no row has this identifier",
which is what a unique key alone enforces, and `issueReusing` the step it
permits. `reuse_admits_old_bearer` shows it handing principal 7's pruned
identifier to principal 8 and admitting the old bearer as principal 8.

## Theorems

* `tokens_step`: a credential in the table after a step was there before
  under the same identifier or is the one the step issued.
* `lastToken_apply`: the mark after a step is the old one or the identifier
  the step issued.
* `lastToken_step`, `lastToken_run`: the high-water mark never decreases.
* `Numbered.initial`, `Numbered.step`, `Numbered.reach`: every credential's
  identifier is at or below the mark.
* `issued_id_fresh`: an identifier the guard accepts belongs to no row.
* `retired_step`, `retired_run`: a retired identifier stays retired.
* `pruned_is_retired`: pruning retires the identifier.
* `retired_denies`: a bearer naming a retired identifier is refused.
* `pruned_id_never_admits`: after a credential is pruned, no bearer naming
  its identifier is admitted in any later state.
* `reissue_refused`: the machine refuses to issue a pruned identifier again.
* `reuse_admits_old_bearer`: under the weaker rule the old bearer is admitted
  with the new owner's authority.
-/

namespace Hub.Iam.Gate

variable {tm : Timing}

/-- A credential in the table after a step was there before under the same
identifier, or is the one the step issued. -/
theorem tokens_step {s : State} {e : Event} {token : Token}
    (mem : token ∈ (apply tm s e).tokens) :
    (∃ old ∈ s.tokens, old.id = token.id) ∨
      ∃ owner scope perms, e = .issueToken token.id owner scope perms := by
  cases e with
  | issueToken id owner scope perms =>
    simp only [apply, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact .inl ⟨token, old, rfl⟩
    · exact .inr ⟨owner, scope, perms, by rw [new]⟩
  | revokeToken id =>
    simp only [apply, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    exact .inl ⟨old, held, by split <;> rfl⟩
  | pruneToken id => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl⟩
  | purgeOrg org clock => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl⟩
  | addScope scope parent =>
    simp only [apply] at mem
    split at mem <;> exact .inl ⟨token, mem, rfl⟩
  | createPrincipal id => exact .inl ⟨token, mem, rfl⟩
  | deletePrincipal id => exact .inl ⟨token, mem, rfl⟩
  | grant principal scope role => exact .inl ⟨token, mem, rfl⟩
  | revoke principal scope => exact .inl ⟨token, mem, rfl⟩
  | createOrg org scope => exact .inl ⟨token, mem, rfl⟩
  | softDeleteOrg org clock => exact .inl ⟨token, mem, rfl⟩
  | restoreOrg org => exact .inl ⟨token, mem, rfl⟩

/-- The high-water mark after a step is the old one, or the identifier the
step issued. -/
theorem lastToken_apply (s : State) (e : Event) :
    (apply tm s e).lastToken = s.lastToken ∨
      ∃ owner scope perms, e = .issueToken (apply tm s e).lastToken owner scope perms := by
  cases e with
  | issueToken id owner scope perms => exact .inr ⟨owner, scope, perms, rfl⟩
  | addScope scope parent =>
    simp only [apply]
    split <;> exact .inl rfl
  | _ => exact .inl rfl

/-- A step never lowers the high-water mark. -/
theorem lastToken_step {s t : State} (step : Step tm s t) : s.lastToken ≤ t.lastToken := by
  obtain ⟨e, allowed, rfl⟩ := step
  rcases lastToken_apply (tm := tm) s e with same | ⟨owner, scope, perms, issued⟩
  · omega
  · rw [issued] at allowed
    exact Nat.le_of_lt allowed.2

/-- No run lowers the high-water mark. -/
theorem lastToken_run {s t : State} (run : Star (Step tm) s t) : s.lastToken ≤ t.lastToken := by
  induction run with
  | refl => exact Nat.le_refl _
  | tail _ step ih => exact Nat.le_trans ih (lastToken_step step)

/-- Every credential's identifier is at or below the high-water mark. -/
def Numbered (s : State) : Prop :=
  ∀ token ∈ s.tokens, token.id ≤ s.lastToken

/-- A new instance has no credentials. -/
theorem Numbered.initial : Numbered State.initial := by
  intro token mem
  simp [State.initial] at mem

/-- Every step keeps identifiers at or below the mark. -/
theorem Numbered.step {s t : State} (numbered : Numbered s) (step : Step tm s t) : Numbered t := by
  have grows := lastToken_step step
  obtain ⟨e, _, rfl⟩ := step
  intro token mem
  rcases tokens_step mem with ⟨old, held, same⟩ | ⟨owner, scope, perms, rfl⟩
  · have := numbered old held
    omega
  · exact Nat.le_refl _

/-- Identifiers are at or below the mark in every reachable state. -/
theorem Numbered.reach {s t : State} (numbered : Numbered s) (run : Star (Step tm) s t) :
    Numbered t :=
  Star.invariant (inv := Numbered) (step := Step tm) (fun _ _ held step => held.step step) run
    numbered

/-- An identifier the guard accepts belongs to no row: the counter rule
implies the unique key. -/
theorem issued_id_fresh {s : State} (numbered : Numbered s) {id owner : Nat} {scope : Scope}
    {perms : List Permission} (allowed : Allowed s (.issueToken id owner scope perms)) :
    ∀ token ∈ s.tokens, token.id ≠ id := by
  intro token mem same
  have := numbered token mem
  have := allowed.2
  omega

/-- An identifier that has been issued and has no row. -/
def Retired (s : State) (id : Nat) : Prop :=
  id ≤ s.lastToken ∧ ∀ token ∈ s.tokens, token.id ≠ id

/-- A retired identifier stays retired: no step gives it a row. -/
theorem retired_step {s t : State} {id : Nat} (retired : Retired s id) (step : Step tm s t) :
    Retired t id := by
  have grows := lastToken_step step
  obtain ⟨e, allowed, rfl⟩ := step
  refine ⟨Nat.le_trans retired.1 grows, fun token mem same => ?_⟩
  rcases tokens_step mem with ⟨old, held, named⟩ | ⟨owner, scope, perms, rfl⟩
  · exact retired.2 old held (named.trans same)
  · have := allowed.2
    have := retired.1
    omega

/-- A retired identifier is retired in every later state. -/
theorem retired_run {s t : State} {id : Nat} (run : Star (Step tm) s t) (retired : Retired s id) :
    Retired t id := by
  induction run with
  | refl => exact retired
  | tail _ step ih => exact retired_step ih step

/-- Pruning a credential retires its identifier. -/
theorem pruned_is_retired {s : State} (numbered : Numbered s) {id : Nat}
    (allowed : Allowed s (.pruneToken id)) : Retired (apply tm s (.pruneToken id)) id := by
  obtain ⟨⟨token, held, named⟩, _⟩ := allowed
  refine ⟨named ▸ numbered token held, fun other mem same => ?_⟩
  have kept := (List.mem_filter.mp mem).2
  exact of_decide_eq_true kept same

/-- A bearer naming a retired identifier is refused. -/
theorem retired_denies {s : State} {r : Request} (retired : Retired s r.token) :
    admits s r = false :=
  unknown_credential_denied
    (List.find?_eq_none.mpr fun token mem => by simpa using retired.2 token mem)

/-- After a credential is pruned, no bearer naming its identifier is admitted
in any later state, whatever is issued afterwards. -/
theorem pruned_id_never_admits {s t : State} (numbered : Numbered s) {r : Request}
    (allowed : Allowed s (.pruneToken r.token))
    (run : Star (Step tm) (apply tm s (.pruneToken r.token)) t) : admits t r = false :=
  retired_denies (retired_run run (pruned_is_retired numbered allowed))

/-! ## The weaker rule -/

/-- The guard a unique key alone enforces: the owner is live and no row has
the identifier. -/
def mayReuse (s : State) (id owner : Nat) : Prop :=
  (s.principals owner).isSome = true ∧ ∀ token ∈ s.tokens, token.id ≠ id

/-- Issuing under the weaker rule: the row is added and no counter is
consulted. -/
def issueReusing (s : State) (id owner : Nat) (scope : Scope) (perms : List Permission) : State :=
  { s with tokens := s.tokens ++ [⟨id, owner, (s.principals owner).getD 0, scope, perms, false⟩] }

/-- Principal 7's credential 1 has been revoked and pruned; principal 8 is a
maintainer. -/
def afterPrune : State :=
  (run Timing.standard State.initial
    [.createPrincipal 7, .createPrincipal 8, .issueToken 1 7 .instance [.publish],
     .revokeToken 1, .pruneToken 1, .grant 8 .instance .maintainer]).2

/-- A publish request at the instance on a bearer of credential 1. -/
def oldBearer : Request :=
  { token := 1, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := .instance }

/-- The machine refuses to issue identifier 1 again, and accepts 2. -/
theorem reissue_refused :
    (run Timing.standard afterPrune [.issueToken 1 8 .instance [.publish]]).1 =
        [some .tokenExists] ∧
      (run Timing.standard afterPrune [.issueToken 2 8 .instance [.publish]]).1 = [none] ∧
      admits (run Timing.standard afterPrune [.issueToken 2 8 .instance [.publish]]).2 oldBearer =
        false := by
  decide

/-- Under the weaker rule identifier 1 has no row, so it may be issued to
principal 8, and the bearer minted from principal 7's pruned credential is
then admitted with principal 8's authority. -/
theorem reuse_admits_old_bearer :
    mayReuse afterPrune 1 8 ∧
      admits (issueReusing afterPrune 1 8 .instance [.publish]) oldBearer = true := by
  refine ⟨⟨by decide, ?_⟩, by decide⟩
  intro token mem
  have empty : afterPrune.tokens = [] := by decide
  rw [empty] at mem
  cases mem

end Hub.Iam.Gate
