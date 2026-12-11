import Hub.Iam.Joined

/-!
# Passkeys in the joined machine

A passkey ceremony has two defences against replay, and they live in two
tables. The **signature counter** (`Hub.Iam.Passkey`) only moves up: an
assertion whose counter is not above the stored one is refused, which is how
a cloned authenticator is detected. The **challenge** is a single-use
artifact (`Hub.Iam.Artifacts`, kind `webauthnChallenge`) that the browser
signs: it is consumed by the transaction that accepts the assertion, and it
expires.

Neither is enough alone. Authenticators that keep no counter always report
zero, and the counter rule must accept zero after zero; for those only the
challenge stops a replay. A challenge with no counter does not notice a
clone. The joined machine therefore carries both, and
`Hub.Iam.Joined.passkeyRule` ties them into one transaction:

* registering a passkey and asserting one each consume a pending, unexpired
  challenge in the same transaction, and nothing else consumes a challenge;
* a registration names a live user, and the passkey is recorded against that
  user's current incarnation;
* an assertion is by a passkey whose user is still live in that incarnation,
  and it is that user's sign-in: it travels with the identity machine's
  `login`, so the session it creates belongs to the passkey's owner and to
  nobody the request names.

A passkey that is removed keeps its counter row. The row is what refuses a
second registration of the same credential identifier, so a removed passkey
cannot be registered again with its counter reset to zero.

## What an implementer must do

* Compare the counter in the statement that writes it, and consume the
  challenge, write the counter, and create the session in one transaction.
* Record a passkey with its user's incarnation and compare the incarnation
  at every assertion; do not rely on deleting passkey rows with the user.
* Keep the counter row of a removed passkey for as long as its credential
  identifier could be presented.
* Prune challenges on a clock: one that is consumed, cancelled, or expired
  by more than the skew bound can be removed.

## Theorems

* `refines_passkeys`, `refines_challenges`: the joined machine takes only
  steps of the passkey machine and of the challenge table.
* `challenges_inv`: the challenge table's invariant holds along every joint
  run.
* `replayed_assertion_refused`: once an assertion with a positive counter is
  accepted, no transaction asserts that counter or a smaller one again.
* `ceremony_consumes_challenge`: a registration or an assertion consumes a
  pending, unexpired challenge bound to the request.
* `challenge_marked_spent`, `reused_challenge_refused`: a consumed challenge
  is never consumed again, in any later state.
* `expired_challenge_refused`: a challenge is not consumed at or after its
  expiry.
* `assertion_signs_in_owner`: an assertion signs in the passkey's own user,
  in the incarnation the passkey was registered to.
* `removed_passkey_refused`: a passkey with no owner row asserts nothing.
* `challenge_can_be_removed`: every challenge can be pruned.
* `passkey_can_be_forgotten`: every passkey can be removed from its user.
* `counterless_replay_stopped_by_challenge`: a replayed assertion from an
  authenticator without a counter passes the counter rule and is refused
  because its challenge is spent.
-/

namespace Hub.Iam.Artifacts

variable {tm : Timing}

/-- A performed effect stays performed. -/
theorem effects_kept {s t : State} (run : Star (Step tm) s t) {key : Nat} (used : key ∈ s.effects) :
    key ∈ t.effects := by
  induction run with
  | refl => exact used
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    cases e with
    | issue kind binding clock => exact ih
    | consume target binding clock =>
      simp only [apply]
      split
      · exact List.mem_cons_of_mem _ ih
      · exact ih
    | cancel target =>
      simp only [apply]
      split <;> exact ih
    | prune target clock => exact ih

end Hub.Iam.Artifacts

namespace Hub.Iam.Joined

variable {tm : Timing}

/-- The joint machine refines the passkey machine. -/
theorem refines_passkeys : Refines (Step tm) Passkey.Step (·.passkeys) := by
  rintro j _ ⟨e, allowed, rfl⟩
  rcases part_refines (apply := Passkey.apply) allowed.passkey with ⟨step, ok, same⟩ | same
  · exact .inl ⟨step, ok, same⟩
  · exact .inr same

/-- The joint machine refines the artifact machine on its challenge table. -/
theorem refines_challenges : Refines (Step tm) (Artifacts.Step tm) (·.challenges) := by
  rintro j _ ⟨e, allowed, rfl⟩
  rcases part_refines (apply := Artifacts.apply tm) allowed.challenge with ⟨step, ok, same⟩ | same
  · exact .inl ⟨step, ok, same⟩
  · exact .inr same

/-- The challenge table's invariant holds along every joint run. -/
theorem challenges_inv {j : State} (run : Star (Step tm) State.initial j) :
    Artifacts.Inv j.challenges :=
  Artifacts.Inv.reach Artifacts.Inv.initial (refines_challenges.star run)

/-! ## Replay -/

/-- A replayed assertion is refused. Once a passkey's stored counter is
positive, no transaction in any later state asserts that counter or a smaller
one: a captured assertion presented again, and a clone that has not counted
past its original, are both refused. -/
theorem replayed_assertion_refused {j k : State} (run : Star (Step tm) j k)
    {credential accepted : Nat} (found : j.passkeys.counters credential = some accepted)
    (positive : 0 < accepted) {e : Event} {counter : Nat}
    (replays : e.passkey = some (.assert credential counter)) (behind : counter ≤ accepted) :
    ¬ Allowed tm k e := by
  intro allowed
  have asserted := allowed.passkey
  rw [replays] at asserted
  exact Passkey.clone_detected (refines_passkeys.star run) found positive behind asserted

/-- A registration or an assertion consumes a challenge in its own
transaction: one that is pending, bound to what the request presents, and
not yet expired on the deciding replica's clock. -/
theorem ceremony_consumes_challenge {j : State} {e : Event} (allowed : Allowed tm j e)
    (ceremony : e.passkey.isSome = true) :
    ∃ key binding clock row, e.challenge = some (.consume key binding clock) ∧
      j.challenges.rows key = some row ∧ row.status = .pending ∧ row.binding = binding ∧
      clock < row.expires := by
  have rule := allowed.rules.2.2.2.2.2.2.2
  have consumes : consumesChallenge e = true := by
    simp only [passkeyRule, Bool.and_eq_true] at rule
    cases part : e.passkey with
    | none => simp [part] at ceremony
    | some step =>
      cases step <;> simp only [part, Bool.and_eq_true] at rule
      · exact rule.2.1
      · exact rule.2.1.1
  cases part : e.challenge with
  | none => simp [consumesChallenge, part] at consumes
  | some step =>
    cases step with
    | consume key binding clock =>
      have ok := allowed.challenge
      rw [part] at ok
      obtain ⟨row, found, pending, bound, live⟩ := Artifacts.consume_before_expiry (tm := tm) ok
      exact ⟨key, binding, clock, row, rfl, found, pending, bound, live⟩
    | issue kind binding clock => simp [consumesChallenge, part] at consumes
    | cancel key => simp [consumesChallenge, part] at consumes
    | prune key clock => simp [consumesChallenge, part] at consumes

/-- The transaction that consumes a challenge records it as spent. -/
theorem challenge_marked_spent {j : State} {e : Event} (allowed : Allowed tm j e)
    {key binding clock : Nat} (consumes : e.challenge = some (.consume key binding clock)) :
    key ∈ (apply tm j e).challenges.effects := by
  have ok := allowed.challenge
  rw [consumes] at ok
  obtain ⟨row, found, _⟩ := Artifacts.consume_before_expiry (tm := tm) ok
  change key ∈ (partApply (Artifacts.apply tm) j.challenges e.challenge).effects
  simp [consumes, partApply, Artifacts.apply, found]

/-- A reused challenge is refused. A challenge that has been consumed is
consumed by no transaction in any later state, whether or not its row has
been pruned in between. -/
theorem reused_challenge_refused {j k : State} (reached : Star (Step tm) State.initial j)
    (run : Star (Step tm) j k) {key : Nat} (used : key ∈ j.challenges.effects) {e : Event}
    {binding clock : Nat} (reuses : e.challenge = some (.consume key binding clock)) :
    ¬ Allowed tm k e := by
  intro allowed
  have ok := allowed.challenge
  rw [reuses] at ok
  exact Artifacts.spent_refused (challenges_inv (reached.trans run))
    (Artifacts.effects_kept (refines_challenges.star run) used) binding clock (tm := tm) ok

/-- A challenge is not consumed at or after its expiry. -/
theorem expired_challenge_refused {j : State} {key : Nat} {row : Artifacts.Artifact}
    (found : j.challenges.rows key = some row) {e : Event} {binding clock : Nat}
    (late : row.expires ≤ clock) (consumes : e.challenge = some (.consume key binding clock)) :
    ¬ Allowed tm j e := by
  intro allowed
  have ok := allowed.challenge
  rw [consumes] at ok
  obtain ⟨other, held, _, _, live⟩ := Artifacts.consume_before_expiry (tm := tm) ok
  rw [found] at held
  cases held
  omega

/-! ## Whose sign-in an assertion is -/

/-- An accepted assertion signs in the user the passkey is registered to, and
only while that user is live in the incarnation the passkey was registered
to. A user deleted and created again does not inherit the old passkeys. -/
theorem assertion_signs_in_owner {j : State} {e : Event} (allowed : Allowed tm j e)
    {credential counter : Nat} (asserts : e.passkey = some (.assert credential counter)) :
    ∃ user incarnation, passkeyOwner j credential = some (user, incarnation) ∧
      j.identity.core.principals user = some incarnation ∧ e.identity = some (.login user) := by
  have rule := allowed.rules.2.2.2.2.2.2.2
  simp only [passkeyRule, asserts, Bool.and_eq_true] at rule
  have owned := rule.2.2
  cases owner : passkeyOwner j credential with
  | none => simp [owner] at owned
  | some pair =>
    obtain ⟨user, incarnation⟩ := pair
    simp only [owner, Bool.and_eq_true, decide_eq_true_eq] at owned
    exact ⟨user, incarnation, rfl, owned.1, owned.2⟩

/-- A passkey that was never registered, or was removed from its user,
asserts nothing. -/
theorem removed_passkey_refused {j : State} {credential : Nat}
    (gone : passkeyOwner j credential = none) {e : Event} {counter : Nat}
    (asserts : e.passkey = some (.assert credential counter)) : ¬ Allowed tm j e := by
  intro allowed
  obtain ⟨_, _, owner, _⟩ := assertion_signs_in_owner allowed asserts
  rw [gone] at owner
  contradiction

/-! ## Exits -/

/-- A transaction with no step of a linked protocol ends no linked row. -/
theorem carried_idle {j : State} {e : Event} (refresh : e.refresh = none)
    (session : e.session = none) (device : e.device = none) (artifact : e.artifact = none)
    (token : e.token = none) : carried tm j e = true := by
  have same {π : Type} (standing : π → Nat → Bool) (p : π) (usable : Nat → Bool)
      (links : List (Nat × Nat)) : Linked.carried standing p p usable links = true :=
    Linked.carried_iff.mpr fun _ _ stood _ => stood
  simp [carried, commit, refresh, session, device, artifact, token, partApply, same]

/-- Every challenge can be pruned: some clock reading is past its expiry by
more than the skew bound, and pruning needs no other machine. -/
theorem challenge_can_be_removed (j : State) {key : Nat} {row : Artifacts.Artifact}
    (found : j.challenges.rows key = some row) :
    CanReach (Step tm) (fun t => t.challenges.rows key = none) j := by
  let e : Event := { challenge := some (.prune key (row.expires + tm.skew + 1)) }
  have allowed : Allowed tm j e :=
    { identity := trivial, refresh := trivial, session := trivial, device := trivial,
      artifact := trivial, token := trivial, owners := trivial, passkey := trivial,
      challenge := by simp [e, partAllowed, Artifacts.Allowed, found],
      synchronized := by
        have idle : carried tm j e = true := carried_idle rfl rfl rfl rfl rfl
        simp [sync, idle, paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule,
          ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession, e] }
  refine .after ⟨e, allowed, rfl⟩ (.now ?_)
  change (partApply (Artifacts.apply tm) j.challenges e.challenge).rows key = none
  simp [e, partApply, Artifacts.apply]

/-- Every passkey can be removed from its user, after which it asserts
nothing. -/
theorem passkey_can_be_forgotten (j : State) (credential : Nat) :
    CanReach (Step tm) (fun t => passkeyOwner t credential = none) j := by
  let e : Event := { forgets := some credential }
  have allowed : Allowed tm j e :=
    { identity := trivial, refresh := trivial, session := trivial, device := trivial,
      artifact := trivial, token := trivial, owners := trivial, passkey := trivial,
      challenge := trivial,
      synchronized := by
        have idle : carried tm j e = true := carried_idle rfl rfl rfl rfl rfl
        simp [sync, idle, paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule,
          ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession, e] }
  refine .after ⟨e, allowed, rfl⟩ (.now ?_)
  change ((ownersAfter j e).find? fun row => decide (row.1 = credential)).map (·.2) = none
  simp [ownersAfter, e, List.find?_eq_none]

/-! ## Why the challenge is needed as well as the counter -/

/-- User 7 registers passkey 1, whose authenticator keeps no counter, with
challenge 1, and signs in with it using challenge 2. -/
def counterless : List Event :=
  [{ identity := some (.createPrincipal 7 true) },
   { challenge := some (.issue .webauthnChallenge 5 0) },
   { passkey := some (.register 1 0), registrant := some 7,
     challenge := some (.consume 1 5 1) },
   { challenge := some (.issue .webauthnChallenge 6 2) },
   { passkey := some (.assert 1 0), challenge := some (.consume 2 6 3),
     identity := some (.login 7), session := some (.login 7 9 3) }]

/-- The recorded sign-in, presented again. -/
def replayedSignIn : Event :=
  { passkey := some (.assert 1 0), challenge := some (.consume 2 6 4),
    identity := some (.login 7), session := some (.login 7 9 4) }

/-- An authenticator without a counter reports zero every time, and the
counter rule accepts zero after zero. The replayed sign-in passes the passkey
machine and is refused by the challenge table, whose challenge is spent. -/
theorem counterless_replay_stopped_by_challenge :
    (run Timing.standard State.initial counterless).1 = [none, none, none, none, none] ∧
      Passkey.Allowed (run Timing.standard State.initial counterless).2.passkeys (.assert 1 0) ∧
      (run Timing.standard (run Timing.standard State.initial counterless).2 [replayedSignIn]).1 =
        [some .challenge] := by
  decide

end Hub.Iam.Joined
