import Hub.Iam.Kernel
import Hub.Iam.Replay
import Hub.Iam.Timing

/-!
# Access tokens

An access token is the long-lived secret a principal holds for months and
trades for short-lived bearers. This module specifies when a token is alive.
What a token may *do* is the kernel's `authorize`; when a bearer minted from
it is honored is `Hub.Iam.Gate`.

## The protocol

A token is `active`, then `rotated`, then `retired`, and never moves
backwards (`phase_never_regresses`).

* **Rotation** marks the old token rotated at the rotating replica's clock
  and issues a successor with the same stored permissions, in one step. The
  guard, that the token is still active, is backed by the compare-and-swap in
  `UPDATE ... SET rotated_at = ? WHERE id = ? AND rotated_at IS NULL AND
  revoked_at IS NULL`, so a token is rotated at most once and two concurrent
  rotations produce one successor (`rotate_once`). A successor never stores a
  permission its predecessor did not (`rotation_never_widens`).
* **Overlap.** A rotated token stays valid for `tokenOverlap` seconds after
  the rotation, so clients holding the old secret can switch
  (`rotation_overlaps`), and never longer (`rotated_dies_after_overlap`).
* **Retirement** is immediate and permanent (`retired_stays_dead`).
* **Expiry** is independent of phase: no token is live at or after its expiry
  on the checking replica's clock (`live_before_expiry`).

Identifiers are drawn from a counter here; in the implementation they are
random and the unique key on the column is the guard. An identifier is never
issued twice.

## Retention

A token row may be deleted once it is retired, expired by more than the skew
bound, or rotated for longer than the overlap by more than the skew bound.
No replica whose clock is within the skew bound would still honor such a row
(`prunable_dead`), and identifiers are never reissued, so a deleted row
authorizes nothing again.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `live_before_expiry`: a live token has not expired.
* `retired_never_live`: a retired token is never live.
* `Phase.le_retired`, `Phase.le_active`: any phase may become retired, and
  only an active token may still be active.
* `atLeast_step`, `phase_never_regresses`: a token's phase only moves
  forward, and a rotation time never changes.
* `rotated_dies_after_overlap`: a rotated token is dead from the end of its
  overlap, forever.
* `retired_stays_dead`: a retired token is dead forever.
* `rotation_never_widens`: a successor stores exactly its predecessor's
  permissions.
* `rotation_overlaps`: for the length of the overlap, the old token and its
  successor are both live.
* `rotate_once`: a rotated token cannot be rotated again.
* `prunable_dead`: a prunable token is dead on every clock within the skew
  bound.
* `token_can_be_removed`: every token can be retired and pruned.
-/

namespace Hub.Iam.Tokens

/-! ## Access tokens -/

/-- Where an access token is in its life. -/
inductive Phase where
  /-- Issued and in use. -/
  | active
  /-- Replaced by a successor at the given time; valid for the overlap. -/
  | rotated (at_ : Nat)
  /-- Withdrawn. -/
  | retired
  deriving DecidableEq, Repr

/-- Whether a token in the first phase may later be in the second. -/
def Phase.le : Phase → Phase → Bool
  | .active, _ => true
  | .rotated first, .rotated second => decide (first = second)
  | .rotated _, .retired => true
  | .retired, .retired => true
  | _, _ => false

/-- One access token row. -/
structure AccessToken where
  /-- The permissions stored with the token. -/
  perms : List Permission
  /-- When it expires. -/
  expires : Nat
  /-- Where it is in its life. -/
  phase : Phase
  deriving DecidableEq, Repr

/-- The token table. -/
structure State where
  /-- The rows, by identifier. -/
  tokens : Map Nat AccessToken
  /-- The last identifier issued. -/
  issued : Nat

/-- The state with no tokens. -/
def State.initial : State := { tokens := Map.empty, issued := 0 }

/-- Whether a token is valid on a replica's clock. -/
def live (tm : Timing) (token : AccessToken) (clock : Nat) : Bool :=
  match token.phase with
  | .active => decide (clock < token.expires)
  | .rotated at_ => decide (clock < token.expires) && decide (clock < at_ + tm.tokenOverlap)
  | .retired => false

/-- Whether a token's row may be deleted on a replica's clock. -/
def prunable (tm : Timing) (token : AccessToken) (clock : Nat) : Bool :=
  match token.phase with
  | .active => decide (token.expires + tm.skew < clock)
  | .rotated at_ =>
    decide (token.expires + tm.skew < clock) || decide (at_ + tm.tokenOverlap + tm.skew < clock)
  | .retired => true

/-- One step of one replica. -/
inductive Event where
  /-- Issue a token with the given stored permissions. -/
  | issue (perms : List Permission) (clock : Nat)
  /-- Rotate a token: mark it rotated and issue its successor. -/
  | rotate (id : Nat) (clock : Nat)
  /-- Retire a token. -/
  | retire (id : Nat)
  /-- Delete a token's row. -/
  | prune (id : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .issue _ _ => True
  | .rotate id clock =>
    match s.tokens id with
    | some token => token.phase = .active ∧ clock < token.expires
    | none => False
  | .retire id => (s.tokens id).isSome = true
  | .prune id clock =>
    match s.tokens id with
    | some token => prunable tm token clock = true
    | none => False

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .issue perms clock =>
    { tokens := s.tokens.set (s.issued + 1) ⟨perms, clock + tm.loginToken, .active⟩
      issued := s.issued + 1 }
  | .rotate id clock =>
    match s.tokens id with
    | some token =>
      { tokens := (s.tokens.set id { token with phase := .rotated clock }).set (s.issued + 1)
          ⟨token.perms, clock + tm.loginToken, .active⟩
        issued := s.issued + 1 }
    | none => s
  | .retire id =>
    match s.tokens id with
    | some token => { s with tokens := s.tokens.set id { token with phase := .retired } }
    | none => s
  | .prune id _ => { s with tokens := s.tokens.erase id }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No token has this identifier. -/
  | unknown
  /-- Rotate: the token was already rotated or retired. -/
  | notActive
  /-- Rotate: the token has expired. -/
  | expired
  /-- Prune: some replica may still honor the token. -/
  | stillLive
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .issue _ _ => .unknown
  | .rotate id _ =>
    match s.tokens id with
    | none => .unknown
    | some token => firstFailure .expired [(decide (token.phase = .active), .notActive)]
  | .retire _ => .unknown
  | .prune id _ =>
    match s.tokens id with
    | none => .unknown
    | some _ => .stillLive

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

/-- A live token has not expired on the checking replica's clock. -/
theorem live_before_expiry {token : AccessToken} {clock : Nat}
    (alive : live tm token clock = true) : clock < token.expires := by
  unfold live at alive
  split at alive <;> simp at alive <;> omega

/-- A retired token is never live. -/
theorem retired_never_live {token : AccessToken} (retired : token.phase = .retired)
    (clock : Nat) : live tm token clock = false := by
  simp [live, retired]

/-- Any phase may become retired. -/
theorem Phase.le_retired (phase : Phase) : phase.le .retired = true := by
  cases phase <;> rfl

/-- Only an active token may still be active. -/
theorem Phase.le_active {phase : Phase} (may : phase.le .active = true) : phase = .active := by
  cases phase <;> simp [Phase.le] at may ⊢

/-- The token with this identifier has been issued, and if its row exists it
has reached at least the given phase. -/
def AtLeast (s : State) (id : Nat) (phase : Phase) : Prop :=
  id ≤ s.issued ∧ ∀ token, s.tokens id = some token → phase.le token.phase = true

/-- A token's phase only moves forward: active, then rotated at one fixed
time, then retired. -/
theorem atLeast_step {s : State} {e : Event} {id : Nat} {phase : Phase}
    (allowed : Allowed tm s e) (reached : AtLeast s id phase) :
    AtLeast (apply tm s e) id phase := by
  obtain ⟨issued, floor⟩ := reached
  have fresh : id ≠ s.issued + 1 := by omega
  cases e with
  | issue perms clock =>
    refine ⟨Nat.le_succ_of_le issued, fun token found => ?_⟩
    simp only [apply, Map.set_other _ _ fresh] at found
    exact floor token found
  | rotate target clock =>
    cases held : s.tokens target with
    | none => simp [Allowed, held] at allowed
    | some old =>
      simp only [Allowed, held] at allowed
      simp only [apply, held]
      refine ⟨Nat.le_succ_of_le issued, fun token found => ?_⟩
      simp only [Map.set_other _ _ fresh] at found
      by_cases same : id = target
      · simp only [same, Map.set_same, Option.some.injEq] at found
        have was := floor old (same ▸ held)
        rw [allowed.1] at was
        rw [Phase.le_active was]
        rfl
      · simp only [Map.set_other _ _ same] at found
        exact floor token found
  | retire target =>
    cases held : s.tokens target with
    | none => simp [Allowed, held] at allowed
    | some old =>
      simp only [apply, held]
      refine ⟨issued, fun token found => ?_⟩
      by_cases same : id = target
      · simp only [same, Map.set_same, Option.some.injEq] at found
        rw [← found]
        exact Phase.le_retired phase
      · simp only [Map.set_other _ _ same] at found
        exact floor token found
  | prune target clock =>
    refine ⟨issued, fun token found => ?_⟩
    by_cases same : id = target
    · simp [apply, same] at found
    · simp only [apply, Map.erase_other _ same] at found
      exact floor token found

/-- A token's phase never regresses across any run. -/
theorem phase_never_regresses {s t : State} {id : Nat} {phase : Phase}
    (run : Star (Step tm) s t) (reached : AtLeast s id phase) : AtLeast t id phase := by
  induction run with
  | refl => exact reached
  | tail _ step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact atLeast_step allowed ih

/-- A token rotated at `at_` is dead from `at_ + tokenOverlap` on, in every
later state, on every clock. -/
theorem rotated_dies_after_overlap {s t : State} {id at_ : Nat} (run : Star (Step tm) s t)
    (rotated : AtLeast s id (.rotated at_)) {token : AccessToken}
    (found : t.tokens id = some token) {clock : Nat} (late : at_ + tm.tokenOverlap ≤ clock) :
    live tm token clock = false := by
  have reached := (phase_never_regresses run rotated).2 token found
  cases phase : token.phase with
  | active => simp [phase, Phase.le] at reached
  | retired => simp [live, phase]
  | rotated other =>
    simp only [phase, Phase.le, decide_eq_true_eq] at reached
    simp only [live, phase, Bool.and_eq_false_iff, decide_eq_false_iff_not]
    exact .inr (by omega)

/-- A retired token is dead in every later state. -/
theorem retired_stays_dead {s t : State} {id : Nat} (run : Star (Step tm) s t)
    (retired : AtLeast s id .retired) {token : AccessToken} (found : t.tokens id = some token)
    (clock : Nat) : live tm token clock = false := by
  have reached := (phase_never_regresses run retired).2 token found
  cases phase : token.phase with
  | active => simp [phase, Phase.le] at reached
  | rotated other => simp [phase, Phase.le] at reached
  | retired => simp [live, phase]

/-- A rotated token cannot be rotated again: one token has one successor. -/
theorem rotate_once {s : State} {id at_ : Nat} (rotated : AtLeast s id (.rotated at_))
    (clock : Nat) : ¬ Allowed tm s (.rotate id clock) := by
  intro allowed
  cases held : s.tokens id with
  | none => simp [Allowed, held] at allowed
  | some token =>
    simp only [Allowed, held] at allowed
    have := rotated.2 token held
    rw [allowed.1] at this
    simp [Phase.le] at this

/-- A successor stores exactly its predecessor's permissions: rotation never
widens a credential. -/
theorem rotation_never_widens {s : State} {id clock : Nat} {token : AccessToken}
    (found : s.tokens id = some token) :
    (apply tm s (.rotate id clock)).tokens (s.issued + 1) =
      some ⟨token.perms, clock + tm.loginToken, .active⟩ := by
  simp [apply, found]

/-- Rotation overlaps old and new: for the length of the overlap, and while
the old token has not expired, the old token and its successor are both
live. -/
theorem rotation_overlaps (valid : tm.Valid) {s : State} {id clock : Nat} {token : AccessToken}
    (found : s.tokens id = some token) (issued : id ≤ s.issued) {later : Nat}
    (within : later < clock + tm.tokenOverlap)
    (unexpired : later < token.expires) :
    ∃ old successor, (apply tm s (.rotate id clock)).tokens id = some old ∧
      (apply tm s (.rotate id clock)).tokens (s.issued + 1) = some successor ∧
      live tm old later = true ∧ live tm successor later = true := by
  have fresh : id ≠ s.issued + 1 := by omega
  have longer := valid.overlap_short
  refine ⟨{ token with phase := .rotated clock }, ⟨token.perms, clock + tm.loginToken, .active⟩,
    ?_, rotation_never_widens found, ?_, ?_⟩
  · simp [apply, found, Map.set_other _ _ fresh]
  · simp only [live, Bool.and_eq_true, decide_eq_true_eq]
    exact ⟨unexpired, within⟩
  · simp only [live, decide_eq_true_eq]
    omega

/-- A prunable token is dead on every clock within the skew bound of the
pruning replica's, so pruning never removes a credential some replica would
still honor. -/
theorem prunable_dead {token : AccessToken} {clock other : Nat}
    (prune : prunable tm token clock = true) (near : clock ≤ other + tm.skew) :
    live tm token other = false := by
  unfold prunable at prune
  unfold live
  split at prune
  · simp only [decide_eq_true_eq] at prune
    simp only [decide_eq_false_iff_not]
    omega
  · simp only [Bool.or_eq_true, decide_eq_true_eq] at prune
    simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
    omega
  · rfl

/-- Every token can be retired and then pruned. -/
theorem token_can_be_removed {s : State} {id : Nat} {token : AccessToken}
    (found : s.tokens id = some token) : CanReach (Step tm) (fun t => t.tokens id = none) s := by
  refine .after ⟨.retire id, by simp [Allowed, found], rfl⟩ ?_
  refine .after ⟨.prune id 0, ?_, rfl⟩ (.now (by simp [apply]))
  simp [Allowed, apply, found, prunable]

end Hub.Iam.Tokens
