import Hub.Lease.Acting

/-!
# Why each rule of the lease is needed

Three weaker designs, each the protocol of `Hub.Lease` with one rule dropped,
and for each a concrete run that reaches the failure the rule prevents.
`Rules` names the three rules; `AllowedUnder` is the step condition under a
subset of them; `allowedUnder_sound` shows that keeping all three gives back
the protocol, so each counterexample differs from the protocol in exactly one
rule.

| Rule dropped | Design | Failure |
| --- | --- | --- |
| `fenced` | The lease gates admission; the write trusts the holder's clock. | A superseded holder's write commits after the takeover. |
| `expiry` | A lock row only its holder can remove. | The holder crashes; the lock is held forever. |
| `fresh` | The token is derived from a static name and a time bucket. | Two replicas hold the same token; both write. |

## Theorems

* `allowedUnder_sound`: with every rule kept, the weakened relation is the
  protocol.
* `admission_only_double_write`: without the fence, a superseded holder's
  write commits under a generation it was never granted.
* `no_expiry_stuck`: without expiry, a crashed holder's lock is never free
  and never held by anyone else.
* `reused_token_double_write`: with a repeated token, two actors both write
  under one generation.
-/

namespace Hub.Lease

open Hub.Clock

variable {α τ ρ : Type} [DecidableEq α] [DecidableEq τ] {tm : Timing}

/-! ## Why each rule is needed -/

/-- Which rules of the design are kept. The protocol keeps all three; each
counterexample drops one. -/
structure Rules where
  /-- An expired lease may be taken over. Without it only a free lease may be
  acquired. -/
  expiry : Bool
  /-- A write compares its token with the current token in the same step.
  Without it the writer trusts its own memory and clock. -/
  fenced : Bool
  /-- An acquisition's token must never have been granted before. -/
  fresh : Bool
  deriving DecidableEq, Repr

/-- The protocol: every rule kept. -/
def Rules.sound : Rules := ⟨true, true, true⟩

/-- A lease that only gates admission: writes are not fenced. -/
def Rules.admissionOnly : Rules := ⟨true, false, true⟩

/-- A lock with no expiry. -/
def Rules.noExpiry : Rules := ⟨false, true, true⟩

/-- A lease whose tokens may repeat. -/
def Rules.reusedToken : Rules := ⟨true, true, false⟩

/-- Whether an actor believes it holds the lease: it remembers a claim whose
expiry is after its own reading. This is the test an admission-only design
applies before a write. -/
def believesLive (s : State α τ ρ) (a : α) (now : Nat) : Bool :=
  match s.memory a with
  | some c => decide (now < c.expires)
  | none => false

/-- When a step may happen under a subset of the rules. -/
def AllowedUnder (r : Rules) (s : State α τ ρ) : Event α τ ρ → Prop
  | .acquire _ now t =>
    (s.holder = none ∨ (r.expiry = true ∧ lapsed now s.holder = true)) ∧
      (r.fresh = true → unused s.grants t = true)
  | .renew a _ => holds s a = true
  | .write a now _ => if r.fenced = true then holds s a = true else believesLive s a now = true
  | .release a => holds s a = true
  | .crash _ => True

/-- Whether a step is allowed under a subset of the rules is decided by
evaluating its guard. -/
instance (r : Rules) (s : State α τ ρ) (e : Event α τ ρ) : Decidable (AllowedUnder r s e) := by
  cases e <;> unfold AllowedUnder <;> infer_instance

/-- One step under a subset of the rules. -/
def StepUnder (r : Rules) (tm : Timing) (s t : State α τ ρ) : Prop :=
  ∃ e, AllowedUnder r s e ∧ t = apply tm s e

omit [DecidableEq α] in
/-- With every rule kept, the weakened relation is the protocol. -/
theorem allowedUnder_sound {s : State α τ ρ} {e : Event α τ ρ} :
    AllowedUnder Rules.sound s e ↔ Allowed s e := by
  cases e with
  | acquire a now t =>
    cases hh : s.holder <;> simp [AllowedUnder, Allowed, Rules.sound, hh, lapsed]
  | renew a now => exact Iff.rfl
  | write a now v => simp [AllowedUnder, Allowed, Rules.sound]
  | release a => exact Iff.rfl
  | crash a => exact Iff.rfl

/-- The lease the counterexamples start from: actors, tokens, and values are
numbers, and nothing has happened. -/
def example0 : State Nat Nat Nat := State.initial 0

/-- **Admission only is not exclusion.** Actor 1 acquires at its reading 0, so
its lease runs to 300. Actor 2's clock reads 300 and it takes the lease over.
Actor 1, whose clock reads 299 (one second of skew, or a stall of any length
before the write lands), still believes it holds the lease and writes. The
write commits under generation 2 with the token of generation 1: a superseded
holder has written after the takeover. The fenced design refuses exactly this
write (`superseded_write_refused`). -/
theorem admission_only_double_write :
    ∃ t, Star (StepUnder Rules.admissionOnly Timing.controller) example0 t ∧
      ∃ c ∈ t.log, ∀ g ∈ t.grants, g.token = c.token → g.generation ≠ c.generation := by
  refine ⟨apply Timing.controller (apply Timing.controller (apply Timing.controller example0
    (.acquire 1 0 11)) (.acquire 2 300 22)) (.write 1 299 7), ?_, ?_⟩
  · exact .tail (.tail (.single ⟨.acquire 1 0 11, by decide, rfl⟩)
      ⟨.acquire 2 300 22, by decide, rfl⟩) ⟨.write 1 299 7, by decide, rfl⟩
  · exact ⟨⟨1, 11, 2, 7⟩, by decide, by decide⟩

/-- **A lock without an expiry is held forever.** Actor 1 acquires and then
crashes. With no expiry rule the lease can never again be free or held under
another token: every step that could change the holder needs the token that
died with actor 1. -/
theorem no_expiry_stuck :
    ∃ s, Star (StepUnder Rules.noExpiry Timing.controller) example0 s ∧
      ¬ CanReach (StepUnder Rules.noExpiry Timing.controller)
        (fun u => ∀ h, u.holder = some h → h.token ≠ 11) s := by
  refine ⟨apply Timing.controller (apply Timing.controller example0 (.acquire 1 0 11)) (.crash 1),
    .tail (.single ⟨.acquire 1 0 11, by decide, rfl⟩) ⟨.crash 1, trivial, rfl⟩, ?_⟩
  rintro ⟨u, run, free⟩
  have stuck : (∃ h, u.holder = some h ∧ h.token = 11) ∧ ∀ a, u.memory a = none := by
    refine Star.invariant
      (inv := fun v : State Nat Nat Nat =>
        (∃ h, v.holder = some h ∧ h.token = 11) ∧ ∀ a, v.memory a = none) ?_ run ?_
    · rintro v _ ⟨⟨h, hh, tok⟩, forgot⟩ ⟨e, allowed, rfl⟩
      have idle : ∀ a, holds v a = false := fun a => by simp [holds, forgot a]
      cases e with
      | acquire a now t =>
        simp [AllowedUnder, Rules.noExpiry, hh] at allowed
      | renew a now =>
        have : holds v a = true := allowed
        rw [idle a] at this
        cases this
      | write a now w =>
        have : holds v a = true := by simpa [AllowedUnder, Rules.noExpiry] using allowed
        rw [idle a] at this
        cases this
      | release a =>
        have : holds v a = true := allowed
        rw [idle a] at this
        cases this
      | crash a =>
        refine ⟨⟨h, hh, tok⟩, fun b => ?_⟩
        simp only [apply, Map.erase]
        split
        · rfl
        · exact forgot b
    · refine ⟨⟨_, rfl, rfl⟩, fun b => ?_⟩
      simp only [apply, Map.erase]
      split
      · rfl
      · next other => simp [example0, State.initial, Map.set, other]
  obtain ⟨⟨h, hh, tok⟩, _⟩ := stuck
  exact free h hh tok

/-- **A predictable token defeats the fence.** Two replicas derive the same
token (here 7), as they do when it is computed from a static worker name and
a time bucket. Actor 1 acquires; actor 2, whose clock is past the expiry,
takes over with the same token. The comparison now passes for both, and both
write under generation 2. -/
theorem reused_token_double_write :
    ∃ t, Star (StepUnder Rules.reusedToken Timing.controller) example0 t ∧
      ∃ c ∈ t.log, ∃ c' ∈ t.log, c.generation = c'.generation ∧ c.actor ≠ c'.actor := by
  refine ⟨apply Timing.controller (apply Timing.controller (apply Timing.controller
    (apply Timing.controller example0 (.acquire 1 0 7)) (.acquire 2 300 7)) (.write 1 0 5))
    (.write 2 300 6), ?_, ?_⟩
  · exact .tail (.tail (.tail (.single ⟨.acquire 1 0 7, by decide, rfl⟩)
      ⟨.acquire 2 300 7, by decide, rfl⟩) ⟨.write 1 0 5, by decide, rfl⟩)
      ⟨.write 2 300 6, by decide, rfl⟩
  · exact ⟨⟨2, 7, 2, 6⟩, by decide, ⟨1, 7, 2, 5⟩, by decide, rfl, by decide⟩

end Hub.Lease
