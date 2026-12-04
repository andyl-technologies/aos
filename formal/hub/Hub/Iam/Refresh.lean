import Hub.Iam.Replay
import Hub.Iam.Timing

/-!
# Refresh families

A CLI login owns a family of refresh credentials: the secrets it trades, one
after another, for its next short-lived bearer. This module specifies
rotation, reuse detection, and the family's lifetimes.

## The protocol

Exactly one credential of a family is current; each is numbered by its
generation. Presenting the current credential while the family is fresh
rotates it: the generation advances, a new credential is returned, and one
access JWT is minted. Presenting an earlier generation is **reuse**: the
secret has been used before, so it has been copied, and the family is
revoked.

The whole decision is `outcome`, and the step that applies it is one
transaction whose guard is the compare-and-swap `UPDATE ... SET consumed_at =
? WHERE hash = ? AND consumed_at IS NULL`. Two replicas presented with the
same credential at once therefore see one rotation and one reuse.

**What a stolen credential yields.** Suppose a credential is copied. Whoever
presents it first is served: one generation mints one bearer
(`one_mint_per_generation`). From then on that generation is consumed
(`rotated_consumes`, `consumed_run`), so when the other party presents it,
at any later time, on any replica, the family is revoked and nothing is
minted (`stolen_credential_kills_family`). After the revocation the family
never mints again (`revoked_never_mints`). Revoking a family also revokes the
login token that backs it, in the same transaction, so `Hub.Iam.Gate` refuses
its outstanding bearers at once (`revoked_not_honored`); a gate that checked
only signatures would still honor them, for at most one access-JWT lifetime
(`honored_within_lifetime`). The legitimate holder attempts a refresh within
one bearer lifetime of the theft, because its own bearer expires, and that
attempt is what kills the family.

**A lost reply is treated as reuse.** If the reply carrying the new
credential is lost, the client retries with the consumed one and the family
is revoked. That is the safe reading of an ambiguous event: the Hub cannot
tell a retry from a thief. The exit is a new login.

**Lifetimes.** A family is fresh while it was used within `refreshIdle` and
was created within `refreshAbsolute`, both on the presenting replica's clock.
No bearer is minted outside those bounds (`mint_within_lifetime`).

## Retention

A family row may be deleted, with all its credentials, once it is revoked or
past either lifetime by more than the skew bound. No replica whose clock is
within the skew bound would still rotate it (`prune_only_dead`), and family
identifiers are never reissued, so a deleted family mints nothing again. The
consumed credentials of a *live* family are never deleted on their own: they
are what reuse detection reads.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `Inv.initial`, `Inv.sameHead`, `Inv.step`, `Inv.reach`: the invariant holds
  in every reachable state.
* `one_mint_per_generation`: no credential mints two bearers.
* `mint_within_lifetime`: a rotation happens only on the current credential
  of an unrevoked family within both lifetimes.
* `outcome_reuse`, `outcome_revoked`: a consumed credential is reuse, and
  every credential of a revoked family is invalid.
* `rotated_consumes`, `consumed_step`, `consumed_run`: a credential that was
  rotated stays consumed.
* `consumed_replay_revokes`: presenting a consumed credential leaves the
  family revoked and mints nothing.
* `stolen_credential_kills_family`: after one use of a credential, any later
  presentation of it revokes the family.
* `revoked_step`, `revoked_run`, `revoked_never_mints`: a revoked family
  stays revoked and never mints again.
* `revoked_not_honored`, `honored_within_lifetime`: a bearer is honored only
  while its family is unrevoked and its own lifetime has not passed.
* `prune_only_dead`: a prunable family rotates on no clock within the skew
  bound.
* `family_can_be_removed`: every family can be revoked and pruned.
* `new_family_refreshable`: under the standard lifetimes a new family can be
  refreshed at the moment its first bearer expires.
-/

namespace Hub.Iam.Refresh

/-! ## Refresh families -/

/-- One refresh family: the chain of refresh credentials of one CLI login. -/
structure Family where
  /-- When the family was created. -/
  born : Nat
  /-- When a credential of the family was last rotated. -/
  lastUsed : Nat
  /-- The generation of the one current credential. Every earlier generation
  is consumed. -/
  head : Nat
  /-- Whether the family is revoked. -/
  revoked : Bool
  deriving DecidableEq, Repr

/-- The family table and the record of bearers minted by rotation. -/
structure State where
  /-- The rows, by identifier. -/
  families : Map Nat Family
  /-- The last family identifier issued. -/
  opened : Nat
  /-- Each rotation that minted a bearer, as family and generation, newest
  first. -/
  minted : List (Nat × Nat)

/-- The state with no families. -/
def State.initial : State := { families := Map.empty, opened := 0, minted := [] }

/-- What presenting a credential does. -/
inductive Outcome where
  /-- The credential was current and the family fresh: rotate and mint. -/
  | rotated
  /-- The credential was consumed before: revoke the family. -/
  | reuse
  /-- The family is revoked or past a lifetime, or the generation was never
  issued: refuse and change nothing. -/
  | invalid
  deriving DecidableEq, Repr

/-- Whether a family is within both lifetimes on a replica's clock. -/
def fresh (tm : Timing) (family : Family) (clock : Nat) : Bool :=
  decide (clock < family.lastUsed + tm.refreshIdle) &&
    decide (clock < family.born + tm.refreshAbsolute)

/-- The decision for one presented credential. -/
def outcome (tm : Timing) (family : Family) (generation clock : Nat) : Outcome :=
  if family.revoked = true then .invalid
  else if generation < family.head then .reuse
  else if generation = family.head ∧ fresh tm family clock = true then .rotated
  else .invalid

/-- One step of one replica. -/
inductive Event where
  /-- Create a family when a login is delivered. Its first credential is
  generation 0. -/
  | start (clock : Nat)
  /-- A client presents the credential of a generation. -/
  | present (family generation : Nat) (clock : Nat)
  /-- Revoke a family: logout, or revocation of the token that backs it. -/
  | revoke (family : Nat)
  /-- Delete a family's row and its credentials. -/
  | prune (family : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. A presentation is a step whenever the family
exists; `outcome` says what it does. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .start _ => True
  | .present family _ _ => (s.families family).isSome = true
  | .revoke family => (s.families family).isSome = true
  | .prune family clock =>
    match s.families family with
    | some row =>
      row.revoked = true ∨ row.born + tm.refreshAbsolute + tm.skew < clock ∨
        row.lastUsed + tm.refreshIdle + tm.skew < clock
    | none => False

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .start clock =>
    { s with families := s.families.set (s.opened + 1) ⟨clock, clock, 0, false⟩
             opened := s.opened + 1 }
  | .present family generation clock =>
    match s.families family with
    | some row =>
      match outcome tm row generation clock with
      | .rotated =>
        { s with
          families := s.families.set family
            { row with head := row.head + 1, lastUsed := max row.lastUsed clock }
          minted := (family, generation) :: s.minted }
      | .reuse => { s with families := s.families.set family { row with revoked := true } }
      | .invalid => s
    | none => s
  | .revoke family =>
    match s.families family with
    | some row => { s with families := s.families.set family { row with revoked := true } }
    | none => s
  | .prune family _ => { s with families := s.families.erase family }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No family has this identifier. -/
  | unknown
  /-- Prune: some replica may still rotate the family. -/
  | stillLive
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .prune family _ =>
    match s.families family with
    | none => .unknown
    | some _ => .stillLive
  | _ => .unknown

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-- A rotation happens only on the current credential of an unrevoked family,
within both lifetimes on the presenting replica's clock. -/
theorem mint_within_lifetime {family : Family} {generation clock : Nat}
    (rotated : outcome tm family generation clock = .rotated) :
    family.revoked = false ∧ generation = family.head ∧
      clock < family.lastUsed + tm.refreshIdle ∧ clock < family.born + tm.refreshAbsolute := by
  unfold outcome at rotated
  split at rotated
  · contradiction
  · next unrevoked =>
    split at rotated
    · contradiction
    · split at rotated
      · next current =>
        have within := current.2
        simp only [fresh, Bool.and_eq_true, decide_eq_true_eq] at within
        exact ⟨by simpa using unrevoked, current.1, within.1, within.2⟩
      · contradiction

/-- A consumed generation of an unrevoked family is reuse. -/
theorem outcome_reuse {family : Family} {generation : Nat} (unrevoked : family.revoked = false)
    (consumed : generation < family.head) (clock : Nat) :
    outcome tm family generation clock = .reuse := by
  simp [outcome, unrevoked, consumed]

/-- Any credential of a revoked family is invalid. -/
theorem outcome_revoked {family : Family} (revoked : family.revoked = true)
    (generation clock : Nat) : outcome tm family generation clock = .invalid := by
  simp [outcome, revoked]

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every family's identifier has been issued. -/
  familiesOpened : ∀ id row, s.families id = some row → id ≤ s.opened
  /-- Every minting was for an issued family, and its generation is consumed
  if the family still exists. -/
  mintedConsumed : ∀ m ∈ s.minted,
    m.1 ≤ s.opened ∧ ∀ row, s.families m.1 = some row → m.2 < row.head
  /-- No generation of a family minted twice. -/
  once : s.minted.Nodup

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial]⟩

/-- Replacing a family's row by one with the same current generation
preserves the invariant. -/
theorem Inv.sameHead {s : State} (inv : Inv s) {id : Nat} {old new : Family}
    (found : s.families id = some old) (same : new.head = old.head) :
    Inv { s with families := s.families.set id new } := by
  refine ⟨fun other row held => ?_, fun m mem => ⟨(inv.mintedConsumed m mem).1, fun row held => ?_⟩,
    inv.once⟩
  · by_cases here : other = id
    · rw [here]
      exact inv.familiesOpened id old found
    · simp only [Map.set_other _ _ here] at held
      exact inv.familiesOpened other row held
  · by_cases here : m.1 = id
    · simp only [here, Map.set_same, Option.some.injEq] at held
      rw [← held, same]
      exact (inv.mintedConsumed m mem).2 old (here ▸ found)
    · simp only [Map.set_other _ _ here] at held
      exact (inv.mintedConsumed m mem).2 row held

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | start clock =>
    refine ⟨fun id row held => ?_, fun m mem => ?_, inv.once⟩
    · by_cases here : id = s.opened + 1
      · exact Nat.le_of_eq here
      · simp only [apply, Map.set_other _ _ here] at held
        exact Nat.le_succ_of_le (inv.familiesOpened id row held)
    · have bound := (inv.mintedConsumed m mem).1
      have other : m.1 ≠ s.opened + 1 := by omega
      refine ⟨Nat.le_succ_of_le bound, fun row held => ?_⟩
      simp only [apply, Map.set_other _ _ other] at held
      exact (inv.mintedConsumed m mem).2 row held
  | present family generation clock =>
    cases found : s.families family with
    | none => simpa [apply, found] using inv
    | some old =>
      cases decided : outcome tm old generation clock with
      | invalid => simpa [apply, found, decided] using inv
      | reuse =>
        simp only [apply, found, decided]
        exact inv.sameHead found rfl
      | rotated =>
        obtain ⟨_, current, _, _⟩ := mint_within_lifetime decided
        simp only [apply, found, decided]
        refine ⟨fun id row held => ?_, fun m mem => ?_, ?_⟩
        · by_cases here : id = family
          · rw [here]
            exact inv.familiesOpened family old found
          · simp only [Map.set_other _ _ here] at held
            exact inv.familiesOpened id row held
        · rcases List.mem_cons.mp mem with rfl | earlier
          · refine ⟨inv.familiesOpened family old found, fun row held => ?_⟩
            simp only [Map.set_same, Option.some.injEq] at held
            rw [← held]
            simp only
            omega
          · refine ⟨(inv.mintedConsumed m earlier).1, fun row held => ?_⟩
            by_cases here : m.1 = family
            · simp only [here, Map.set_same, Option.some.injEq] at held
              have := (inv.mintedConsumed m earlier).2 old (here ▸ found)
              rw [← held]
              simp only
              omega
            · simp only [Map.set_other _ _ here] at held
              exact (inv.mintedConsumed m earlier).2 row held
        · refine List.nodup_cons.mpr ⟨fun again => ?_, inv.once⟩
          have := (inv.mintedConsumed _ again).2 old found
          simp only at this
          omega
  | revoke family =>
    cases found : s.families family with
    | none => simpa [apply, found] using inv
    | some old =>
      simp only [apply, found]
      exact inv.sameHead found rfl
  | prune family clock =>
    refine ⟨fun id row held => ?_, fun m mem => ⟨(inv.mintedConsumed m mem).1, fun row held => ?_⟩,
      inv.once⟩
    · by_cases here : id = family
      · simp [apply, here] at held
      · simp only [apply, Map.erase_other _ here] at held
        exact inv.familiesOpened id row held
    · by_cases here : m.1 = family
      · simp [apply, here] at held
      · simp only [apply, Map.erase_other _ here] at held
        exact (inv.mintedConsumed m mem).2 row held

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- No credential mints two bearers, whatever replicas do and in whatever
order. -/
theorem one_mint_per_generation {s : State} (run : Star (Step tm) State.initial s) :
    s.minted.Nodup :=
  (Inv.initial.reach run).once

/-- The generation of this family has been consumed. -/
def Consumed (s : State) (family generation : Nat) : Prop :=
  family ≤ s.opened ∧ ∀ row, s.families family = some row → generation < row.head

/-- The family has been issued and, if its row exists, is revoked. -/
def Revoked (s : State) (family : Nat) : Prop :=
  family ≤ s.opened ∧ ∀ row, s.families family = some row → row.revoked = true

/-- A rotation consumes the credential it was given. -/
theorem rotated_consumes {s : State} {family generation clock : Nat} {row : Family}
    (found : s.families family = some row) (issued : family ≤ s.opened)
    (rotated : outcome tm row generation clock = .rotated) :
    Consumed (apply tm s (.present family generation clock)) family generation := by
  obtain ⟨_, current, _, _⟩ := mint_within_lifetime rotated
  refine ⟨by simpa [apply, found, rotated] using issued, fun after held => ?_⟩
  simp only [apply, found, rotated, Map.set_same, Option.some.injEq] at held
  rw [← held]
  simp only
  omega

/-- A consumed credential stays consumed across any step. -/
theorem consumed_step {s : State} {e : Event} {family generation : Nat}
    (consumed : Consumed s family generation) :
    Consumed (apply tm s e) family generation := by
  obtain ⟨issued, behind⟩ := consumed
  have other : family ≠ s.opened + 1 := by omega
  cases e with
  | start clock =>
    refine ⟨Nat.le_succ_of_le issued, fun row held => ?_⟩
    simp only [apply, Map.set_other _ _ other] at held
    exact behind row held
  | present target presented clock =>
    cases found : s.families target with
    | none => simpa [apply, found] using ⟨issued, behind⟩
    | some old =>
      cases decided : outcome tm old presented clock with
      | invalid => simpa [apply, found, decided] using ⟨issued, behind⟩
      | reuse =>
        refine ⟨by simpa [apply, found, decided] using issued, fun row held => ?_⟩
        by_cases here : family = target
        · simp only [apply, found, decided, here, Map.set_same, Option.some.injEq] at held
          rw [← held]
          exact behind old (here ▸ found)
        · simp only [apply, found, decided, Map.set_other _ _ here] at held
          exact behind row held
      | rotated =>
        refine ⟨by simpa [apply, found, decided] using issued, fun row held => ?_⟩
        by_cases here : family = target
        · simp only [apply, found, decided, here, Map.set_same, Option.some.injEq] at held
          have := behind old (here ▸ found)
          rw [← held]
          simp only
          omega
        · simp only [apply, found, decided, Map.set_other _ _ here] at held
          exact behind row held
  | revoke target =>
    cases found : s.families target with
    | none => simpa [apply, found] using ⟨issued, behind⟩
    | some old =>
      refine ⟨by simpa [apply, found] using issued, fun row held => ?_⟩
      by_cases here : family = target
      · simp only [apply, found, here, Map.set_same, Option.some.injEq] at held
        rw [← held]
        exact behind old (here ▸ found)
      · simp only [apply, found, Map.set_other _ _ here] at held
        exact behind row held
  | prune target clock =>
    refine ⟨issued, fun row held => ?_⟩
    by_cases here : family = target
    · simp [apply, here] at held
    · simp only [apply, Map.erase_other _ here] at held
      exact behind row held

/-- A consumed credential stays consumed across any run. -/
theorem consumed_run {s t : State} {family generation : Nat} (run : Star (Step tm) s t)
    (consumed : Consumed s family generation) : Consumed t family generation := by
  induction run with
  | refl => exact consumed
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact consumed_step ih

/-- Presenting a consumed credential leaves the family revoked and mints
nothing. -/
theorem consumed_replay_revokes {s : State} {family generation : Nat}
    (consumed : Consumed s family generation) (clock : Nat) :
    Revoked (apply tm s (.present family generation clock)) family ∧
      (apply tm s (.present family generation clock)).minted = s.minted := by
  cases found : s.families family with
  | none =>
    refine ⟨⟨by simpa [apply, found] using consumed.1, fun row held => ?_⟩, by simp [apply, found]⟩
    simp [apply, found] at held
  | some old =>
    cases status : old.revoked with
    | true =>
      have decided := outcome_revoked (tm := tm) status generation clock
      refine ⟨⟨by simpa [apply, found, decided] using consumed.1, fun row held => ?_⟩,
        by simp [apply, found, decided]⟩
      simp only [apply, found, decided, Option.some.injEq] at held
      rw [← held]
      exact status
    | false =>
      have decided := outcome_reuse (tm := tm) status (consumed.2 old found) clock
      refine ⟨⟨by simpa [apply, found, decided] using consumed.1, fun row held => ?_⟩,
        by simp [apply, found, decided]⟩
      simp only [apply, found, decided, Map.set_same, Option.some.injEq] at held
      rw [← held]

/-- A copied credential is good for one use. Once either holder has rotated
it, then after any run whatsoever, the other holder's presentation of the
same credential revokes the family and mints nothing. -/
theorem stolen_credential_kills_family {s t : State} {family generation clock : Nat}
    {row : Family} (found : s.families family = some row) (issued : family ≤ s.opened)
    (rotated : outcome tm row generation clock = .rotated)
    (later : Star (Step tm) (apply tm s (.present family generation clock)) t) (again : Nat) :
    Revoked (apply tm t (.present family generation again)) family ∧
      (apply tm t (.present family generation again)).minted = t.minted :=
  consumed_replay_revokes (consumed_run later (rotated_consumes found issued rotated)) again

/-- A revoked family stays revoked across any step. -/
theorem revoked_step {s : State} {e : Event} {family : Nat} (revoked : Revoked s family) :
    Revoked (apply tm s e) family := by
  obtain ⟨issued, dead⟩ := revoked
  have other : family ≠ s.opened + 1 := by omega
  cases e with
  | start clock =>
    refine ⟨Nat.le_succ_of_le issued, fun row held => ?_⟩
    simp only [apply, Map.set_other _ _ other] at held
    exact dead row held
  | present target presented clock =>
    cases found : s.families target with
    | none => simpa [apply, found] using ⟨issued, dead⟩
    | some old =>
      cases decided : outcome tm old presented clock with
      | invalid => simpa [apply, found, decided] using ⟨issued, dead⟩
      | reuse =>
        refine ⟨by simpa [apply, found, decided] using issued, fun row held => ?_⟩
        by_cases here : family = target
        · simp only [apply, found, decided, here, Map.set_same, Option.some.injEq] at held
          rw [← held]
        · simp only [apply, found, decided, Map.set_other _ _ here] at held
          exact dead row held
      | rotated =>
        refine ⟨by simpa [apply, found, decided] using issued, fun row held => ?_⟩
        by_cases here : family = target
        · have unrevoked := (mint_within_lifetime decided).1
          rw [dead old (here ▸ found)] at unrevoked
          contradiction
        · simp only [apply, found, decided, Map.set_other _ _ here] at held
          exact dead row held
  | revoke target =>
    cases found : s.families target with
    | none => simpa [apply, found] using ⟨issued, dead⟩
    | some old =>
      refine ⟨by simpa [apply, found] using issued, fun row held => ?_⟩
      by_cases here : family = target
      · simp only [apply, found, here, Map.set_same, Option.some.injEq] at held
        rw [← held]
      · simp only [apply, found, Map.set_other _ _ here] at held
        exact dead row held
  | prune target clock =>
    refine ⟨issued, fun row held => ?_⟩
    by_cases here : family = target
    · simp [apply, here] at held
    · simp only [apply, Map.erase_other _ here] at held
      exact dead row held

/-- A revoked family stays revoked across any run. -/
theorem revoked_run {s t : State} {family : Nat} (run : Star (Step tm) s t)
    (revoked : Revoked s family) : Revoked t family := by
  induction run with
  | refl => exact revoked
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact revoked_step ih

/-- A revoked family never mints again: every minting recorded for it after
any run was already recorded when it was revoked. -/
theorem revoked_never_mints {s t : State} {family : Nat} (run : Star (Step tm) s t)
    (revoked : Revoked s family) (generation : Nat)
    (minted : (family, generation) ∈ t.minted) : (family, generation) ∈ s.minted := by
  induction run with
  | refl => exact minted
  | @tail mid final earlier step ih =>
    obtain ⟨e, _, rfl⟩ := step
    have still := revoked_run earlier revoked
    cases e with
    | present target presented clock =>
      cases held : mid.families target with
      | none => exact ih (by simpa [apply, held] using minted)
      | some old =>
        cases decided : outcome tm old presented clock with
        | invalid => exact ih (by simpa [apply, held, decided] using minted)
        | reuse => exact ih (by simpa [apply, held, decided] using minted)
        | rotated =>
          simp only [apply, held, decided, List.mem_cons, Prod.mk.injEq] at minted
          rcases minted with ⟨here, _⟩ | earlierMint
          · have unrevoked := (mint_within_lifetime decided).1
            rw [still.2 old (here ▸ held)] at unrevoked
            contradiction
          · exact ih earlierMint
    | start clock => exact ih minted
    | revoke target =>
      refine ih ?_
      simp only [apply] at minted
      split at minted <;> exact minted
    | prune target clock => exact ih minted

/-- Whether a bearer minted from a family is honored on a replica's clock:
its own lifetime has not passed and its family exists and is not revoked. -/
def honored (tm : Timing) (s : State) (family mintedAt clock : Nat) : Bool :=
  decide (clock < mintedAt + tm.accessJwt) &&
    match s.families family with
    | some row => !row.revoked
    | none => false

/-- A bearer is honored for at most one access-JWT lifetime. -/
theorem honored_within_lifetime {s : State} {family mintedAt clock : Nat}
    (ok : honored tm s family mintedAt clock = true) : clock < mintedAt + tm.accessJwt := by
  simp only [honored, Bool.and_eq_true, decide_eq_true_eq] at ok
  exact ok.1

/-- A bearer of a revoked family is not honored, however recently it was
minted. -/
theorem revoked_not_honored {s : State} {family : Nat} (revoked : Revoked s family)
    (mintedAt clock : Nat) : honored tm s family mintedAt clock = false := by
  cases found : s.families family with
  | none => simp [honored, found]
  | some row => simp [honored, found, revoked.2 row found]

/-- A prunable family rotates on no clock within the skew bound of the
pruning replica's, so pruning never removes a login some replica would still
refresh. -/
theorem prune_only_dead {s : State} {family clock : Nat} {row : Family}
    (allowed : Allowed tm s (.prune family clock)) (found : s.families family = some row)
    {other : Nat} (near : clock ≤ other + tm.skew) (generation : Nat) :
    outcome tm row generation other ≠ .rotated := by
  intro rotated
  obtain ⟨unrevoked, _, idle, absolute⟩ := mint_within_lifetime rotated
  simp only [Allowed, found] at allowed
  rcases allowed with revoked | late | late
  · rw [unrevoked] at revoked
    contradiction
  · omega
  · omega

/-- Every family can be revoked and then pruned. -/
theorem family_can_be_removed {s : State} {family : Nat} {row : Family}
    (found : s.families family = some row) :
    CanReach (Step tm) (fun t => t.families family = none) s := by
  refine .after ⟨.revoke family, by simp [Allowed, found], rfl⟩ ?_
  refine .after ⟨.prune family 0, ?_, rfl⟩ (.now (by simp [apply]))
  simp [Allowed, apply, found]

/-- Under the standard lifetimes a new family can be refreshed at the moment
its first bearer expires. -/
theorem new_family_refreshable (clock : Nat) :
    outcome Timing.standard ⟨clock, clock, 0, false⟩ 0 (clock + Timing.standard.accessJwt) =
      .rotated := by
  simp [outcome, fresh, Timing.standard] <;> omega

end Hub.Iam.Refresh
