import Hub.Upload.TokenRefusal

/-!
# Any number of sessions on any number of final keys

`Hub.Upload.Complete` and `Hub.Upload.Token` are the protocol around one
final key, with any number of sessions competing for it. A deployment has
many final keys. This module puts one copy of the token protocol at every
key and states the headline theorems once for the whole.

The construction is a product. The state gives each key its own sessions,
journals, staging objects, guard, and tokens; a step is a step of the
protocol at one key and leaves every other key as it was (`Step`). Keys
share nothing in the model: a session belongs to the key it was admitted
for, a guard to its key, and a token names its key, so a token signed for
one key is refused at every other (`Hub.Upload.Token.wrongKey_refused`). The
quota a principal's sessions draw on is per session here, as in the
single-key model; quota arithmetic across keys is not modelled.

Because a step at one key changes nothing at another, what the product
reaches at a key is what the protocol reaches there (`reach_key`), and what
the protocol can reach at a key the product can reach with every other key
untouched (`canReach_key`). Every theorem about one key therefore holds at
every key of the whole, and the headlines are restated in that form.

A database restore and the staging upload's own lifecycle are not part of
this product: `Hub.Upload.Restore` and `Hub.Upload.Lifecycle` model them for
one session, and `Hub.Upload.RestoreGuard` and `Hub.Upload.LifecycleInvariant`
relate those models to the guard and to the staging object used here.

## Theorems

* `reach_key`: at every key, the product reaches only states of the protocol.
* `canReach_key`: an exit of the protocol at one key is an exit of the product.
* `committed_holds_admitted`: at every key, a committed session's final key
  holds the admitted bytes at the incarnation its row names.
* `outcomes_exclusive`: at every key, a row on the abort side was never answered
  as stored and a stored promotion's row is `promoting` or `committed`.
* `landing_needs_token`: at every key, a request that can still take effect
  belongs to a promotion with a recorded token for the admitted bytes.
* `aborted_leaves_nothing`: at every key, an aborted session holds no quota, no
  slot, and no reservation, and its staging object is removed or on record as a
  leak.
* `session_can_finish`: every admitted session at every key can end.
* `later_session_can_reserve`: at every key, an admitted session whose book is
  open can come to hold the reservation.
-/

namespace Hub.Upload.Keys

/-- A final key. -/
abbrev Key := Nat

/-- The whole: the token protocol's state at every key. -/
abbrev State := Key → Token.State

/-- No key has been written and no session admitted. -/
def State.init : State :=
  fun _ => .init

/-- The whole with one key's state replaced. -/
def State.set (s : State) (k : Key) (x : Token.State) : State :=
  fun j => if j = k then x else s j

/-- One step of the whole: a step of the protocol at one key. `su` gives
each key its setup. -/
def Step (su : Key → Token.Setup) (s t : State) : Prop :=
  ∃ k e, Token.Allowed (su k) (s k) e ∧ t = s.set k (Token.apply (su k) (s k) e)

variable {su : Key → Token.Setup} {s : State}

/-- At every key, the whole reaches only states the protocol reaches. -/
theorem reach_key (run : Star (Step su) .init s) (k : Key) :
    Star (Token.Step (su k)) .init (s k) := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    obtain ⟨j, e, allowed, rfl⟩ := h
    by_cases same : k = j
    · subst same
      refine .tail ih ⟨e, allowed, ?_⟩
      simp [State.set]
    · simpa [State.set, same] using ih

/-- A run of the protocol at one key is a run of the whole that leaves every
other key as it was. -/
theorem star_key (k : Key) {x : Token.State} (run : Star (Token.Step (su k)) (s k) x) :
    Star (Step su) s (s.set k x) := by
  induction run with
  | refl =>
    have same : s.set k (s k) = s := by
      funext j
      by_cases h : j = k <;> simp [State.set, h]
    rw [same]
    exact .refl s
  | tail _ h ih =>
    obtain ⟨e, allowed, rfl⟩ := h
    refine .tail ih ⟨k, e, by simpa [State.set] using allowed, ?_⟩
    funext j
    by_cases h : j = k <;> simp [State.set, h]

/-- An exit of the protocol at one key is an exit of the whole. -/
theorem canReach_key (k : Key) {good : Token.State → Prop}
    (can : CanReach (Token.Step (su k)) good (s k)) :
    CanReach (Step su) (fun t => good (t k)) s := by
  obtain ⟨x, run, found⟩ := can
  exact ⟨s.set k x, star_key k run, by simpa [State.set] using found⟩

/-! ## The headlines, at every key -/

/-- Every key's setup has valid timing and an unforgeable signature. -/
structure Sound (su : Key → Token.Setup) : Prop where
  /-- The timing constants are valid. -/
  valid : ∀ k, (su k).cfg.Valid
  /-- Signatures cannot be forged. -/
  unforgeable : ∀ k, (su k).unforgeable = true

/-- At every key, a committed session's row names an incarnation of the
final key at which the admitted bytes hold. -/
theorem committed_holds_admitted (sound : Sound su) (run : Star (Step su) .init s) {k : Key}
    {i : Nat} {r : Row} (row : ((s k).base.sess i).row = some r)
    (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      Holds (s k).base.guard incarnation upload r.declared :=
  Token.committed_holds_admitted (sound.valid k) (sound.unforgeable k) (reach_key run k) row
    committed

/-- At every key, commit and abort exclude each other: a row on the abort
side has no completion receipt and its promotion was never answered as
stored, and a promotion answered as stored belongs to a row that is
`promoting` or `committed`. -/
theorem outcomes_exclusive (sound : Sound su) (run : Star (Step su) .init s) {k : Key} {i : Nat}
    {r : Row} (row : ((s k).base.sess i).row = some r) :
    (r.phase.abortSide = true → r.final = none ∧
      ∀ rc incarnation upload, (s k).base.guard.receipts (promoteOp i) = some rc →
        rc.result ≠ .stored incarnation upload) ∧
    (∀ rc incarnation upload, (s k).base.guard.receipts (promoteOp i) = some rc →
      rc.result = .stored incarnation upload → r.phase = .promoting ∨ r.phase = .committed) :=
  let agree := Token.row_guard_agree
    (Token.Bound.reach (sound.valid k) (sound.unforgeable k) (reach_key run k)) row
  ⟨agree.2.1, agree.2.2.1⟩

/-- At every key, a request that can still take effect at the final key
belongs to the guard's pending intent, and if that is a session's promotion
the guard holds a recorded token naming the row's version and admitted
bytes. No client capability is among them. -/
theorem landing_needs_token (sound : Sound su) (run : Star (Step su) .init s) {k : Key}
    {attempt : Nat}
    (lands : Effect.Allowed (su k).cfg.guard (s k).base.guard (.land attempt)) :
    ∃ p, (s k).base.guard.pending = some p ∧ p.attempt = attempt ∧
      ∀ i : Nat, p.id = promoteOp i →
        ∃ tok r, (s k).recorded i = some tok ∧ ((s k).base.sess i).row = some r ∧
          r.phase = .promoting ∧ tok.version = r.version ∧ tok.body = r.declared ∧
          p.kind = .put tok.body :=
  Token.landing_needs_token
    (Token.Bound.reach (sound.valid k) (sound.unforgeable k) (reach_key run k)) lands

/-- At every key, an aborted session leaves nothing behind: its quota and
slot are released, its book is closed, it does not hold the reservation, no
removal is outstanding, and its staging object is removed or on record as a
leak. -/
theorem aborted_leaves_nothing (sound : Sound su) (run : Star (Step su) .init s) {k : Key}
    {i : Nat} {r : Row} (row : ((s k).base.sess i).row = some r) (aborted : r.phase = .aborted) :
    r.quota = .released ∧ r.slot = false ∧ (s k).base.barred i = true ∧
      (s k).base.owner ≠ some i ∧ ((s k).base.sess i).clean ≠ .pending ∧
      (((s k).base.sess i).stage = .removed ∨ ((s k).base.sess i).leak.isSome = true) :=
  Hub.Upload.aborted_leaves_nothing
    (Token.inv (sound.valid k) (sound.unforgeable k) (reach_key run k)) row aborted

/-- Every admitted session at every key can reach a terminal row with its
journal deleted, whatever the other keys are doing. -/
theorem session_can_finish (sound : Sound su) (run : Star (Step su) .init s) {k : Key} {i : Nat}
    {r : Row} (row : ((s k).base.sess i).row = some r) :
    CanReach (Step su) (fun t => ((t k).base.sess i).deletedJ = true) s :=
  canReach_key k
    (Token.session_can_finish (sound.valid k) (sound.unforgeable k) (reach_key run k) row)

/-- At every key, an admitted session whose book is open can come to hold
the reservation: no key stays reserved for ever. -/
theorem later_session_can_reserve (sound : Sound su) (run : Star (Step su) .init s) {k : Key}
    {j : Nat} (admitted : ((s k).base.sess j).row.isSome = true)
    («open» : (s k).base.barred j = false) :
    CanReach (Step su) (fun t => (t k).base.owner = some j) s :=
  canReach_key k
    (Token.later_session_can_reserve (sound.valid k) (sound.unforgeable k) (reach_key run k)
      admitted «open»)

end Hub.Upload.Keys
